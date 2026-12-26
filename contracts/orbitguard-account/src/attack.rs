#![cfg(test)]

use crate::test::{to_scval, TestHarness};
use ed25519_dalek::SigningKey as EdSigningKey;
use orbitguard_pq_owner::PQ_CONTEXT;
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger, MuxedAddress as _},
    token, Address, Env, MuxedAddress,
};

/// Adversarial wrapper contract attempting multiple `SAC.transfer` calls inside a single tx
/// (tests multi-entry tx bounded strictly by sliding window caps).
#[contract]
pub struct MultiTransferWrapper;

#[contractimpl]
impl MultiTransferWrapper {
    pub fn batch_two(env: Env, token_id: Address, from: Address, to: Address, amount: i128) {
        let tc = token::Client::new(&env, &token_id);
        tc.transfer(&from, &to, &amount);
        tc.transfer(&from, &to, &amount);
    }
}

#[test]
#[should_panic(expected = "Error(Contract, #12)")]
fn a01_rogue_unapproved_recipient_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    let rogue = h.rogue.clone();
    h.pq_approve_merchant(&m, 500);
    h.agent_transfer(&rogue, 10);
}

#[test]
#[should_panic(expected = "Error(Contract, #13)")]
fn a02_exceeds_max_per_payment_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 1_000);
    h.agent_transfer(&m, 501);
}

#[test]
#[should_panic(expected = "Error(Contract, #14)")]
fn a03_exceeds_per_merchant_cap_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 200);
    h.agent_transfer(&m, 201);
}

#[test]
#[should_panic(expected = "Error(Contract, #15)")]
fn a04_cross_hour_boundary_burst_2x_rejected() {
    let mut h = TestHarness::new(500, 500, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);
    // Advance forward to the final second of the current hour bucket so the second tx crosses into head_slot + 1.
    let base_slot = h.env.ledger().timestamp() / 3_600;
    let boundary = (base_slot + 1) * 3_600;
    h.env.ledger().set_timestamp(boundary - 1);
    h.agent_transfer(&m, 500);
    // 2 seconds later across clock-hour boundary (new bucket): still blocked by 2-slot 1h cap!
    h.env.ledger().set_timestamp(boundary + 1);
    h.agent_transfer(&m, 1);
}

#[test]
#[should_panic(expected = "Error(Contract, #16)")]
fn a05_cross_midnight_24h_boundary_clustering_rejected() {
    let mut h = TestHarness::new(1_000, 1_000, 1_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 1_000);
    // Advance forward to the final second of the current hour bucket, then jump 86,399s forward across 24 buckets.
    let base_slot = h.env.ledger().timestamp() / 3_600;
    let t0 = (base_slot + 1) * 3_600 - 1;
    h.env.ledger().set_timestamp(t0);
    h.agent_transfer(&m, 1_000);
    assert_eq!(h.client().get_window_status().head_slot, base_slot);
    // 86,399s later (24 buckets ahead, still < 24h): MUST still reject!
    h.env.ledger().set_timestamp(t0 + 86_399);
    h.agent_transfer(&m, 1);
}

#[test]
fn a06_dust_dos_500_tiny_payments_do_not_break_or_bypass_caps() {
    let mut h = TestHarness::new(10, 500, 500);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 10);
    // Execute 500 x 1-unit micro-payments (hits exact 500 cap without DoS or storage growth).
    for i in 0..500u64 {
        if i % 50 == 0 {
            h.env.ledger().set_sequence_number(1_000 + i as u32);
        }
        h.agent_transfer(&m, 1);
    }
    assert_eq!(h.token_client().balance(&m), 500);
    assert_eq!(h.client().get_window_status().remaining_24h, 0);
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")]
fn a07_hidden_sac_approve_laundering_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    let rogue = h.rogue.clone();
    h.pq_approve_merchant(&m, 500);

    // Agent attempts to sign SAC `approve(from=account, spender=rogue, amount=500, live_until=2000)`.
    let inv = h.build_fn_invocation(
        &h.token_id,
        "approve",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, rogue.clone()),
            to_scval(&h.env, 500i128),
            to_scval(&h.env, 2_000u32),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let entry = h.sign_agent_entry(&sk, None, inv);
    h.env.set_auths(&[entry]);
    h.token_client().approve(&h.account_id, &rogue, &500, &2_000);
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")]
fn a08_malicious_sac_burn_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let inv = h.build_fn_invocation(
        &h.token_id,
        "burn",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, 100i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let entry = h.sign_agent_entry(&sk, None, inv);
    h.env.set_auths(&[entry]);
    h.token_client().burn(&h.account_id, &100);
}

#[test]
#[should_panic(expected = "Error(Contract, #9)")]
fn a09_disallowed_secondary_token_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);

    let other_admin = Address::generate(&h.env);
    let other_token = h
        .env
        .register_stellar_asset_contract_v2(other_admin)
        .address();
    token::StellarAssetClient::new(&h.env, &other_token)
        .mock_all_auths()
        .mint(&h.account_id, &1_000);
    h.env.set_auths(&[]);

    let inv = h.build_fn_invocation(
        &other_token,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, MuxedAddress::from(m.clone())),
            to_scval(&h.env, 10i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let entry = h.sign_agent_entry(&sk, None, inv);
    h.env.set_auths(&[entry]);
    token::Client::new(&h.env, &other_token).transfer(&h.account_id, &m, &10);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn a10_zero_amount_transfer_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);
    h.agent_transfer(&m, 0);
}

#[test]
#[should_panic(expected = "Unauthorized function call for address")]
fn a11_agent_cannot_escalate_to_update_limits() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let inv = h.build_fn_invocation(
        &h.account_id,
        "update_limits",
        std::vec![
            to_scval(&h.env, 999_999i128),
            to_scval(&h.env, 999_999i128),
            to_scval(&h.env, 999_999i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let entry = h.sign_agent_entry(&sk, None, inv);
    h.env.set_auths(&[entry]);
    h.client().update_limits(&999_999, &999_999, &999_999);
}

#[test]
#[should_panic(expected = "Unauthorized function call for address")]
fn a12_agent_cannot_call_owner_withdraw() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let rogue = h.rogue.clone();
    let inv = h.build_fn_invocation(
        &h.account_id,
        "withdraw",
        std::vec![
            to_scval(&h.env, rogue.clone()),
            to_scval(&h.env, 100i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let entry = h.sign_agent_entry(&sk, None, inv);
    h.env.set_auths(&[entry]);
    h.client().withdraw(&rogue, &100);
}

#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn a13_paused_vault_blocks_compliant_payment() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);
    h.pq_set_paused(true);
    h.agent_transfer(&m, 10);
}

#[test]
fn a14_pause_and_resume_preserves_allowlist_and_limits() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);
    h.pq_set_paused(true);
    h.pq_set_paused(false);
    // Rules intact after unpause (unlike OZ remove_context_rule!).
    h.agent_transfer(&m, 50);
    assert_eq!(h.token_client().balance(&m), 50);
}

#[test]
#[should_panic(expected = "Error(Contract, #6)")]
fn a15_wrong_ed25519_signer_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 500);

    let fake_sk = EdSigningKey::from_bytes(&[0xEEu8; 32]);
    let inv = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, MuxedAddress::from(m.clone())),
            to_scval(&h.env, 10i128),
        ],
        std::vec![],
    );
    let entry = h.sign_agent_entry(&fake_sk, None, inv);
    h.env.set_auths(&[entry]);
    h.token_client().transfer(&h.account_id, &m, &10);
}

#[test]
fn a16_multi_entry_wrapper_still_strictly_bounded_by_sliding_window() {
    let mut h = TestHarness::new(300, 500, 500);
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 300);

    let wrapper_id = h.env.register(MultiTransferWrapper, ());
    let wrapper = MultiTransferWrapperClient::new(&h.env, &wrapper_id);

    // Two valid entries of 200 each (total 400 <= 500) succeed.
    let inv1 = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, MuxedAddress::from(m.clone())),
            to_scval(&h.env, 200i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let e1 = h.sign_agent_entry(&sk, None, inv1.clone());
    let e2 = h.sign_agent_entry(&sk, None, inv1);
    h.env.set_auths(&[e1, e2]);
    wrapper.batch_two(&h.token_id, &h.account_id, &m, &200);
    assert_eq!(h.token_client().balance(&m), 400);

    // Now attempting two more entries of 100 each (total +200 -> 600 > 500) MUST fail!
    let inv2 = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, MuxedAddress::from(m.clone())),
            to_scval(&h.env, 100i128),
        ],
        std::vec![],
    );
    let e3 = h.sign_agent_entry(&sk, None, inv2.clone());
    let e4 = h.sign_agent_entry(&sk, None, inv2);
    h.env.set_auths(&[e3, e4]);
    let res = wrapper.try_batch_two(&h.token_id, &h.account_id, &m, &100);
    assert!(res.is_err());
    // Balance unchanged because entire tx rolled back atomically.
    assert_eq!(h.token_client().balance(&m), 400);
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn a17_ml_dsa_65_corrupted_sig_cannot_withdraw() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let rogue = h.rogue.clone();
    let inv = h.build_fn_invocation(
        &h.account_id,
        "withdraw",
        std::vec![
            to_scval(&h.env, rogue.clone()),
            to_scval(&h.env, 100i128),
        ],
        std::vec![],
    );
    let sk = h.pq_sk.clone();
    let entry = h.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, true);
    h.env.set_auths(&[entry]);
    h.client().withdraw(&rogue, &100);
}

#[test]
#[should_panic(expected = "Unauthorized function call for address")]
fn a18_transfer_owner_without_new_owner_auth_rejected() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    let dead_addr = Address::generate(&h.env);
    let inv = h.build_fn_invocation(
        &h.account_id,
        "transfer_owner",
        std::vec![to_scval(&h.env, dead_addr.clone())],
        std::vec![],
    );
    let sk = h.pq_sk.clone();
    let e_old = h.sign_pq_owner_entry(&sk, inv, PQ_CONTEXT, false);
    // Missing new_owner auth -> must reject!
    h.env.set_auths(&[e_old]);
    h.client().transfer_owner(&dead_addr);
}

#[test]
fn a19_cap84_muxed_address_canonical_allowlist_and_cap() {
    let mut h = TestHarness::new(500, 1_000, 2_000);
    // Use a Contract address (or Account) wrapped in MuxedAddress with distinct 64-bit muxed IDs.
    let m = h.merchant.clone();
    h.pq_approve_merchant(&m, 300);

    let mux1 = MuxedAddress::new(m.clone(), 1001u64);
    let mux2 = MuxedAddress::new(m.clone(), 9999u64);

    // Invoice #1001 succeeds under single canonical allowlist entry!
    let inv1 = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, mux1.clone()),
            to_scval(&h.env, 120i128),
        ],
        std::vec![],
    );
    let sk = h.agent_sk.clone();
    let e1 = h.sign_agent_entry(&sk, None, inv1);
    h.env.set_auths(&[e1]);
    h.token_client().transfer(&h.account_id, &mux1, &120);

    // Invoice #9999 also succeeds under the SAME single canonical allowlist entry!
    let inv2 = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, mux2.clone()),
            to_scval(&h.env, 180i128),
        ],
        std::vec![],
    );
    let e2 = h.sign_agent_entry(&sk, None, inv2);
    h.env.set_auths(&[e2]);
    h.token_client().transfer(&h.account_id, &mux2, &180);
    assert_eq!(h.token_client().balance(&m), 300);

    // Invoice #9999 exceeding merchant max_per_payment (301 > 300) MUST reject!
    let inv3 = h.build_fn_invocation(
        &h.token_id,
        "transfer",
        std::vec![
            to_scval(&h.env, h.account_id.clone()),
            to_scval(&h.env, mux2.clone()),
            to_scval(&h.env, 301i128),
        ],
        std::vec![],
    );
    let e3 = h.sign_agent_entry(&sk, None, inv3);
    h.env.set_auths(&[e3]);
    let res = h.token_client().try_transfer(&h.account_id, &mux2, &301);
    assert!(res.is_err());
    assert_eq!(h.token_client().balance(&m), 300);
}

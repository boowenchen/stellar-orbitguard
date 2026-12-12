#![cfg(test)]

extern crate std;

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::{Client as TokenClient, StellarAssetClient},
    Address, BytesN, Env, String,
};

fn setup() -> (
    Env,
    Address,
    Address,
    Address,
    Address,
    Address,
    Address,
) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.timestamp = 1_765_500_000;
    });

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let merchant = Address::generate(&env);
    let rogue_merchant = Address::generate(&env);
    let token_admin = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(token_admin);
    let token_addr = sac.address();
    let admin_client = StellarAssetClient::new(&env, &token_addr);
    admin_client.mint(&owner, &10_000_000_000); // 1,000 XLM (7 decimals)

    let contract_id = env.register(OrbitGuardContract, ());
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    // per_tx_limit = 50 XLM, daily_limit = 100 XLM
    client.init(&owner, &agent, &token_addr, &500_000_000, &1_000_000_000);
    client.deposit(&owner, &5_000_000_000); // 500 XLM deposited
    client.approve_merchant(
        &merchant,
        &400_000_000, // 40 XLM merchant cap
        &String::from_str(&env, "Oracle Data API"),
    );

    (env, contract_id, owner, agent, merchant, rogue_merchant, token_addr)
}

fn req_id(env: &Env, seed: u8) -> BytesN<32> {
    BytesN::from_array(env, &[seed; 32])
}

#[test]
fn test_pay_x402_happy_path_and_receipt() {
    let (env, contract_id, _owner, _agent, merchant, _rogue, token_addr) = setup();
    let client = OrbitGuardContractClient::new(&env, &contract_id);
    let token = TokenClient::new(&env, &token_addr);

    let receipt = client.pay_x402(
        &merchant,
        &250_000_000, // 25 XLM
        &req_id(&env, 1),
        &String::from_str(&env, "GET /v1/market/xlm-usd"),
    );

    assert_eq!(receipt.id, 1);
    assert_eq!(receipt.amount, 250_000_000);
    assert_eq!(receipt.merchant, merchant);
    assert_eq!(token.balance(&merchant), 250_000_000);
    assert_eq!(client.vault_balance(), 4_750_000_000);
    assert_eq!(client.get_remaining_daily_budget(), 750_000_000);
    assert!(client.is_request_used(&req_id(&env, 1)));

    let stored = client.get_receipt(&1).unwrap();
    assert_eq!(stored, receipt);

    let m = client.get_merchant(&merchant).unwrap();
    assert_eq!(m.total_paid, 250_000_000);
    assert_eq!(m.tx_count, 1);
}

#[test]
fn test_rejects_unapproved_merchant_and_revoked_merchant() {
    let (env, contract_id, _owner, _agent, merchant, rogue, _token_addr) = setup();
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    let res = client.try_pay_x402(
        &rogue,
        &10_000_000,
        &req_id(&env, 2),
        &String::from_str(&env, "rogue call"),
    );
    assert_eq!(res, Err(Ok(GuardError::MerchantNotApproved)));

    client.revoke_merchant(&merchant);
    let res2 = client.try_pay_x402(
        &merchant,
        &10_000_000,
        &req_id(&env, 3),
        &String::from_str(&env, "after revoke"),
    );
    assert_eq!(res2, Err(Ok(GuardError::MerchantNotApproved)));
}

#[test]
fn test_enforces_merchant_cap_per_tx_cap_and_daily_rollover() {
    let (env, contract_id, _owner, _agent, merchant, _rogue, _token_addr) = setup();
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    // Exceeds merchant cap (40 XLM) even though below per_tx_limit (50 XLM)
    let res = client.try_pay_x402(
        &merchant,
        &450_000_000,
        &req_id(&env, 10),
        &String::from_str(&env, "over merchant cap"),
    );
    assert_eq!(res, Err(Ok(GuardError::ExceedsMerchantCap)));

    // Exceeds global per_tx_limit (50 XLM)
    let res2 = client.try_pay_x402(
        &merchant,
        &550_000_000,
        &req_id(&env, 11),
        &String::from_str(&env, "over per tx"),
    );
    assert_eq!(res2, Err(Ok(GuardError::ExceedsPerTxLimit)));

    // Spend 40 + 40 = 80 XLM today, then 30 XLM should fail daily cap (100 XLM)
    client.pay_x402(&merchant, &400_000_000, &req_id(&env, 12), &String::from_str(&env, "tx1"));
    client.pay_x402(&merchant, &400_000_000, &req_id(&env, 13), &String::from_str(&env, "tx2"));
    assert_eq!(client.get_remaining_daily_budget(), 200_000_000);

    let res3 = client.try_pay_x402(
        &merchant,
        &300_000_000,
        &req_id(&env, 14),
        &String::from_str(&env, "over daily"),
    );
    assert_eq!(res3, Err(Ok(GuardError::ExceedsDailyLimit)));

    // Advance ledger by 1 UTC day -> daily budget resets cleanly!
    env.ledger().with_mut(|l| {
        l.timestamp += 86_400;
    });
    assert_eq!(client.get_remaining_daily_budget(), 1_000_000_000);
    let r = client.pay_x402(
        &merchant,
        &300_000_000,
        &req_id(&env, 15),
        &String::from_str(&env, "next day tx"),
    );
    assert_eq!(r.id, 3);
    assert_eq!(client.get_remaining_daily_budget(), 700_000_000);
}

#[test]
fn test_replay_protection_and_pause_kill_switch() {
    let (env, contract_id, _owner, _agent, merchant, _rogue, _token_addr) = setup();
    let client = OrbitGuardContractClient::new(&env, &contract_id);

    let id = req_id(&env, 42);
    client.pay_x402(&merchant, &100_000_000, &id, &String::from_str(&env, "invoice-42"));

    // Duplicate request_id rejected
    let dup = client.try_pay_x402(&merchant, &100_000_000, &id, &String::from_str(&env, "invoice-42"));
    assert_eq!(dup, Err(Ok(GuardError::DuplicateRequestId)));

    // Emergency kill-switch pauses agent immediately
    client.set_paused(&true);
    let paused = client.try_pay_x402(
        &merchant,
        &10_000_000,
        &req_id(&env, 43),
        &String::from_str(&env, "while paused"),
    );
    assert_eq!(paused, Err(Ok(GuardError::VaultPaused)));

    // Unpause restores service
    client.set_paused(&false);
    let ok = client.pay_x402(
        &merchant,
        &10_000_000,
        &req_id(&env, 43),
        &String::from_str(&env, "after unpause"),
    );
    assert_eq!(ok.id, 2);
}

#[test]
fn test_escrow_release_and_expired_refund() {
    let (env, contract_id, owner, agent, merchant, _rogue, token_addr) = setup();
    let client = OrbitGuardContractClient::new(&env, &contract_id);
    let token = TokenClient::new(&env, &token_addr);

    let now = env.ledger().timestamp();
    let esc1 = client.create_escrow(
        &merchant,
        &200_000_000,
        &req_id(&env, 50),
        &String::from_str(&env, "batch-inference-job-1"),
        &(now + 3600),
    );
    assert_eq!(esc1.status, EscrowStatus::Open);
    assert_eq!(client.available_balance(), 4_800_000_000);
    assert_eq!(client.get_remaining_daily_budget(), 800_000_000);

    // Owner cannot withdraw locked escrow funds
    let over_wd = client.try_withdraw(&owner, &4_900_000_000);
    assert_eq!(over_wd, Err(Ok(GuardError::InsufficientVaultBalance)));

    // Release escrow #1 to merchant
    let rel = client.release_escrow(&esc1.id);
    assert_eq!(rel.status, EscrowStatus::Released);
    assert_eq!(token.balance(&merchant), 200_000_000);

    // Create escrow #2, agent cannot refund before expiry, can refund after expiry
    let esc2 = client.create_escrow(
        &merchant,
        &150_000_000,
        &req_id(&env, 51),
        &String::from_str(&env, "batch-inference-job-2"),
        &(now + 600),
    );
    let early = client.try_refund_escrow(&agent, &esc2.id);
    assert_eq!(early, Err(Ok(GuardError::EscrowNotExpired)));

    env.ledger().with_mut(|l| {
        l.timestamp += 601;
    });
    let refunded = client.refund_escrow(&agent, &esc2.id);
    assert_eq!(refunded.status, EscrowStatus::Refunded);
    // Same-day refund restores daily budget
    assert_eq!(client.get_remaining_daily_budget(), 800_000_000);
    assert_eq!(client.available_balance(), 4_800_000_000);
}

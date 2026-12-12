#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, token, Address, BytesN, Env,
    String,
};

const SECONDS_PER_DAY: u64 = 86_400;
const INSTANCE_TTL_THRESHOLD: u32 = 17_280; // ~1 day of ledgers
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400; // ~30 days of ledgers
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GuardError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidAmount = 3,
    InvalidLimits = 4,
    VaultPaused = 5,
    MerchantNotApproved = 6,
    ExceedsPerTxLimit = 7,
    ExceedsMerchantCap = 8,
    ExceedsDailyLimit = 9,
    DuplicateRequestId = 10,
    InsufficientVaultBalance = 11,
    EscrowNotFound = 12,
    EscrowNotOpen = 13,
    EscrowNotExpired = 14,
    InvalidExpiry = 15,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyConfig {
    pub owner: Address,
    pub agent: Address,
    pub token: Address,
    pub per_tx_limit: i128,
    pub daily_limit: i128,
    pub paused: bool,
    pub current_day: u64,
    pub spent_today: i128,
    pub total_spent: i128,
    pub receipt_count: u64,
    pub escrow_count: u64,
    pub locked_escrow_total: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantRule {
    pub merchant: Address,
    pub max_per_tx: i128,
    pub label: String,
    pub enabled: bool,
    pub total_paid: i128,
    pub tx_count: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentReceipt {
    pub id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub request_id: BytesN<32>,
    pub memo: String,
    pub timestamp: u64,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum EscrowStatus {
    Open = 0,
    Released = 1,
    Refunded = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowRecord {
    pub id: u64,
    pub merchant: Address,
    pub amount: i128,
    pub request_id: BytesN<32>,
    pub memo: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: EscrowStatus,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Policy,
    Merchant(Address),
    Receipt(u64),
    Escrow(u64),
    UsedRequest(BytesN<32>),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X402PaidEvent {
    #[topic]
    pub merchant: Address,
    pub receipt_id: u64,
    pub amount: i128,
    pub request_id: BytesN<32>,
    pub spent_today: i128,
    pub remaining_daily: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowCreatedEvent {
    #[topic]
    pub merchant: Address,
    pub escrow_id: u64,
    pub amount: i128,
    pub request_id: BytesN<32>,
    pub expires_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowSettledEvent {
    #[topic]
    pub merchant: Address,
    pub escrow_id: u64,
    pub amount: i128,
    pub refunded: bool,
}

#[contract]
pub struct OrbitGuardContract;

#[contractimpl]
impl OrbitGuardContract {
    /// Initialize the policy vault with a human owner, autonomous agent signer,
    /// Stellar Asset Contract (SAC) token address, and hard spending caps.
    pub fn init(
        env: Env,
        owner: Address,
        agent: Address,
        token: Address,
        per_tx_limit: i128,
        daily_limit: i128,
    ) -> Result<PolicyConfig, GuardError> {
        if env.storage().instance().has(&DataKey::Policy) {
            return Err(GuardError::AlreadyInitialized);
        }
        owner.require_auth();
        validate_limits(per_tx_limit, daily_limit)?;

        let current_day = env.ledger().timestamp() / SECONDS_PER_DAY;
        let policy = PolicyConfig {
            owner,
            agent,
            token,
            per_tx_limit,
            daily_limit,
            paused: false,
            current_day,
            spent_today: 0,
            total_spent: 0,
            receipt_count: 0,
            escrow_count: 0,
            locked_escrow_total: 0,
        };
        save_policy(&env, &policy);
        Ok(policy)
    }

    /// Deposit SAC tokens into the vault. Any address may fund the vault.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, GuardError> {
        if amount <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        from.require_auth();
        let policy = load_policy(&env)?;
        let token_client = token::Client::new(&env, &policy.token);
        let vault_addr = env.current_contract_address();
        token_client.transfer(&from, &vault_addr, &amount);
        extend_instance(&env);
        Ok(token_client.balance(&vault_addr))
    }

    /// Owner withdraws unlocked funds from the vault back to any destination.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<i128, GuardError> {
        if amount <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let policy = load_policy(&env)?;
        policy.owner.require_auth();

        let token_client = token::Client::new(&env, &policy.token);
        let vault_addr = env.current_contract_address();
        let available = token_client.balance(&vault_addr) - policy.locked_escrow_total;
        if amount > available {
            return Err(GuardError::InsufficientVaultBalance);
        }
        token_client.transfer(&vault_addr, &to, &amount);
        extend_instance(&env);
        Ok(token_client.balance(&vault_addr))
    }

    /// Owner approves (or updates) a merchant in the on-chain allowlist with a per-merchant tx cap.
    pub fn approve_merchant(
        env: Env,
        merchant: Address,
        max_per_tx: i128,
        label: String,
    ) -> Result<MerchantRule, GuardError> {
        if max_per_tx <= 0 {
            return Err(GuardError::InvalidAmount);
        }
        let policy = load_policy(&env)?;
        policy.owner.require_auth();

        let key = DataKey::Merchant(merchant.clone());
        let existing: Option<MerchantRule> = env.storage().persistent().get(&key);
        let (total_paid, tx_count) = match existing {
            Some(prev) => (prev.total_paid, prev.tx_count),
            None => (0, 0),
        };

        let rule = MerchantRule {
            merchant: merchant.clone(),
            max_per_tx,
            label,
            enabled: true,
            total_paid,
            tx_count,
        };
        env.storage().persistent().set(&key, &rule);
        extend_persistent(&env, &key);
        extend_instance(&env);
        Ok(rule)
    }

    /// Owner revokes a merchant so the agent can no longer pay it.
    pub fn revoke_merchant(env: Env, merchant: Address) -> Result<MerchantRule, GuardError> {
        let policy = load_policy(&env)?;
        policy.owner.require_auth();

        let key = DataKey::Merchant(merchant.clone());
        let mut rule: MerchantRule = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(GuardError::MerchantNotApproved)?;
        rule.enabled = false;
        env.storage().persistent().set(&key, &rule);
        extend_persistent(&env, &key);
        extend_instance(&env);
        Ok(rule)
    }

    /// Owner updates per-tx and daily budget caps.
    pub fn update_limits(
        env: Env,
        per_tx_limit: i128,
        daily_limit: i128,
    ) -> Result<PolicyConfig, GuardError> {
        validate_limits(per_tx_limit, daily_limit)?;
        let mut policy = load_policy(&env)?;
        policy.owner.require_auth();
        roll_day_if_needed(&env, &mut policy);
        policy.per_tx_limit = per_tx_limit;
        policy.daily_limit = daily_limit;
        save_policy(&env, &policy);
        Ok(policy)
    }

    /// Owner rotates the authorized autonomous agent signer key.
    pub fn rotate_agent(env: Env, new_agent: Address) -> Result<PolicyConfig, GuardError> {
        let mut policy = load_policy(&env)?;
        policy.owner.require_auth();
        policy.agent = new_agent;
        save_policy(&env, &policy);
        Ok(policy)
    }

    /// Owner emergency kill-switch: freeze or unfreeze all agent payments immediately.
    pub fn set_paused(env: Env, paused: bool) -> Result<PolicyConfig, GuardError> {
        let mut policy = load_policy(&env)?;
        policy.owner.require_auth();
        policy.paused = paused;
        save_policy(&env, &policy);
        Ok(policy)
    }

    /// Instant x402 / MPP settlement called by the autonomous agent.
    /// Enforces: agent auth, unpaused, allowlisted merchant, per-tx cap, merchant cap,
    /// rolling UTC-day budget, request_id replay protection, and unlocked balance check.
    pub fn pay_x402(
        env: Env,
        merchant: Address,
        amount: i128,
        request_id: BytesN<32>,
        memo: String,
    ) -> Result<PaymentReceipt, GuardError> {
        let mut policy = load_policy(&env)?;
        policy.agent.require_auth();

        let mut m_rule = check_and_reserve_budget(
            &env,
            &mut policy,
            &merchant,
            amount,
            &request_id,
        )?;

        let token_client = token::Client::new(&env, &policy.token);
        let vault_addr = env.current_contract_address();
        token_client.transfer(&vault_addr, &merchant, &amount);

        policy.receipt_count += 1;
        let receipt_id = policy.receipt_count;
        policy.total_spent += amount;

        m_rule.total_paid += amount;
        m_rule.tx_count += 1;
        let m_key = DataKey::Merchant(merchant.clone());
        env.storage().persistent().set(&m_key, &m_rule);
        extend_persistent(&env, &m_key);

        let receipt = PaymentReceipt {
            id: receipt_id,
            merchant: merchant.clone(),
            amount,
            request_id: request_id.clone(),
            memo,
            timestamp: env.ledger().timestamp(),
        };
        let r_key = DataKey::Receipt(receipt_id);
        env.storage().persistent().set(&r_key, &receipt);
        extend_persistent(&env, &r_key);

        let remaining_daily = policy.daily_limit - policy.spent_today;
        let spent_today = policy.spent_today;
        save_policy(&env, &policy);

        X402PaidEvent {
            merchant,
            receipt_id,
            amount,
            request_id,
            spent_today,
            remaining_daily,
        }
        .publish(&env);

        Ok(receipt)
    }

    /// Lock funds under the agent's daily budget for an async agent-to-agent task or
    /// metered API job. Releases upon completion or refunds after `expires_at`.
    pub fn create_escrow(
        env: Env,
        merchant: Address,
        amount: i128,
        request_id: BytesN<32>,
        memo: String,
        expires_at: u64,
    ) -> Result<EscrowRecord, GuardError> {
        let now = env.ledger().timestamp();
        if expires_at <= now {
            return Err(GuardError::InvalidExpiry);
        }
        let mut policy = load_policy(&env)?;
        policy.agent.require_auth();

        let _m_rule = check_and_reserve_budget(
            &env,
            &mut policy,
            &merchant,
            amount,
            &request_id,
        )?;

        policy.escrow_count += 1;
        let escrow_id = policy.escrow_count;
        policy.locked_escrow_total += amount;

        let record = EscrowRecord {
            id: escrow_id,
            merchant: merchant.clone(),
            amount,
            request_id: request_id.clone(),
            memo,
            created_at: now,
            expires_at,
            status: EscrowStatus::Open,
        };
        let e_key = DataKey::Escrow(escrow_id);
        env.storage().persistent().set(&e_key, &record);
        extend_persistent(&env, &e_key);
        save_policy(&env, &policy);

        EscrowCreatedEvent {
            merchant,
            escrow_id,
            amount,
            request_id,
            expires_at,
        }
        .publish(&env);

        Ok(record)
    }

    /// Release an open escrow to the merchant once the agent verifies task delivery.
    pub fn release_escrow(env: Env, escrow_id: u64) -> Result<EscrowRecord, GuardError> {
        let mut policy = load_policy(&env)?;
        policy.agent.require_auth();

        let e_key = DataKey::Escrow(escrow_id);
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&e_key)
            .ok_or(GuardError::EscrowNotFound)?;
        if record.status != EscrowStatus::Open {
            return Err(GuardError::EscrowNotOpen);
        }

        record.status = EscrowStatus::Released;
        policy.locked_escrow_total -= record.amount;
        policy.total_spent += record.amount;

        let m_key = DataKey::Merchant(record.merchant.clone());
        if let Some(mut m_rule) = env.storage().persistent().get::<DataKey, MerchantRule>(&m_key) {
            m_rule.total_paid += record.amount;
            m_rule.tx_count += 1;
            env.storage().persistent().set(&m_key, &m_rule);
            extend_persistent(&env, &m_key);
        }

        let token_client = token::Client::new(&env, &policy.token);
        let vault_addr = env.current_contract_address();
        token_client.transfer(&vault_addr, &record.merchant, &record.amount);

        env.storage().persistent().set(&e_key, &record);
        extend_persistent(&env, &e_key);
        save_policy(&env, &policy);

        EscrowSettledEvent {
            merchant: record.merchant.clone(),
            escrow_id,
            amount: record.amount,
            refunded: false,
        }
        .publish(&env);

        Ok(record)
    }

    /// Refund an expired escrow back to the vault's available balance (callable by agent or owner).
    /// Also credits back today's daily budget if refunded on the same UTC day.
    pub fn refund_escrow(
        env: Env,
        caller: Address,
        escrow_id: u64,
    ) -> Result<EscrowRecord, GuardError> {
        let mut policy = load_policy(&env)?;
        if caller != policy.agent && caller != policy.owner {
            policy.owner.require_auth();
        } else {
            caller.require_auth();
        }

        let e_key = DataKey::Escrow(escrow_id);
        let mut record: EscrowRecord = env
            .storage()
            .persistent()
            .get(&e_key)
            .ok_or(GuardError::EscrowNotFound)?;
        if record.status != EscrowStatus::Open {
            return Err(GuardError::EscrowNotOpen);
        }
        let now = env.ledger().timestamp();
        if caller != policy.owner && now < record.expires_at {
            return Err(GuardError::EscrowNotExpired);
        }

        roll_day_if_needed(&env, &mut policy);
        record.status = EscrowStatus::Refunded;
        policy.locked_escrow_total -= record.amount;
        if record.created_at / SECONDS_PER_DAY == policy.current_day
            && policy.spent_today >= record.amount
        {
            policy.spent_today -= record.amount;
        }

        env.storage().persistent().set(&e_key, &record);
        extend_persistent(&env, &e_key);
        save_policy(&env, &policy);

        EscrowSettledEvent {
            merchant: record.merchant.clone(),
            escrow_id,
            amount: record.amount,
            refunded: true,
        }
        .publish(&env);

        Ok(record)
    }

    // ---------- Read-Only Audit & MCP Views ----------

    pub fn get_policy(env: Env) -> Result<PolicyConfig, GuardError> {
        let mut policy = load_policy(&env)?;
        roll_day_if_needed(&env, &mut policy);
        Ok(policy)
    }

    pub fn get_remaining_daily_budget(env: Env) -> Result<i128, GuardError> {
        let mut policy = load_policy(&env)?;
        roll_day_if_needed(&env, &mut policy);
        let remaining = policy.daily_limit - policy.spent_today;
        Ok(if remaining > 0 { remaining } else { 0 })
    }

    pub fn vault_balance(env: Env) -> Result<i128, GuardError> {
        let policy = load_policy(&env)?;
        let token_client = token::Client::new(&env, &policy.token);
        Ok(token_client.balance(&env.current_contract_address()))
    }

    pub fn available_balance(env: Env) -> Result<i128, GuardError> {
        let policy = load_policy(&env)?;
        let token_client = token::Client::new(&env, &policy.token);
        let bal = token_client.balance(&env.current_contract_address());
        Ok(bal - policy.locked_escrow_total)
    }

    pub fn get_merchant(env: Env, merchant: Address) -> Option<MerchantRule> {
        env.storage().persistent().get(&DataKey::Merchant(merchant))
    }

    pub fn get_receipt(env: Env, receipt_id: u64) -> Option<PaymentReceipt> {
        env.storage().persistent().get(&DataKey::Receipt(receipt_id))
    }

    pub fn get_escrow(env: Env, escrow_id: u64) -> Option<EscrowRecord> {
        env.storage().persistent().get(&DataKey::Escrow(escrow_id))
    }

    pub fn is_request_used(env: Env, request_id: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::UsedRequest(request_id))
    }
}

fn validate_limits(per_tx_limit: i128, daily_limit: i128) -> Result<(), GuardError> {
    if per_tx_limit <= 0 || daily_limit <= 0 || per_tx_limit > daily_limit {
        return Err(GuardError::InvalidLimits);
    }
    Ok(())
}

fn load_policy(env: &Env) -> Result<PolicyConfig, GuardError> {
    env.storage()
        .instance()
        .get(&DataKey::Policy)
        .ok_or(GuardError::NotInitialized)
}

fn save_policy(env: &Env, policy: &PolicyConfig) {
    env.storage().instance().set(&DataKey::Policy, policy);
    extend_instance(env);
}

fn roll_day_if_needed(env: &Env, policy: &mut PolicyConfig) {
    let today = env.ledger().timestamp() / SECONDS_PER_DAY;
    if today > policy.current_day {
        policy.current_day = today;
        policy.spent_today = 0;
    }
}

fn check_and_reserve_budget(
    env: &Env,
    policy: &mut PolicyConfig,
    merchant: &Address,
    amount: i128,
    request_id: &BytesN<32>,
) -> Result<MerchantRule, GuardError> {
    if amount <= 0 {
        return Err(GuardError::InvalidAmount);
    }
    if policy.paused {
        return Err(GuardError::VaultPaused);
    }
    roll_day_if_needed(env, policy);

    let m_key = DataKey::Merchant(merchant.clone());
    let m_rule: MerchantRule = env
        .storage()
        .persistent()
        .get(&m_key)
        .ok_or(GuardError::MerchantNotApproved)?;
    if !m_rule.enabled {
        return Err(GuardError::MerchantNotApproved);
    }

    if amount > policy.per_tx_limit {
        return Err(GuardError::ExceedsPerTxLimit);
    }
    if amount > m_rule.max_per_tx {
        return Err(GuardError::ExceedsMerchantCap);
    }
    if policy.spent_today + amount > policy.daily_limit {
        return Err(GuardError::ExceedsDailyLimit);
    }

    let req_key = DataKey::UsedRequest(request_id.clone());
    if env.storage().persistent().has(&req_key) {
        return Err(GuardError::DuplicateRequestId);
    }

    let token_client = token::Client::new(env, &policy.token);
    let available =
        token_client.balance(&env.current_contract_address()) - policy.locked_escrow_total;
    if amount > available {
        return Err(GuardError::InsufficientVaultBalance);
    }

    env.storage().persistent().set(&req_key, &true);
    extend_persistent(env, &req_key);
    policy.spent_today += amount;
    Ok(m_rule)
}

fn extend_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
}

fn extend_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND_TO);
}

#[cfg(test)]
mod test;

#![no_std]

mod window;

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    crypto::Hash,
    symbol_short, token, Address, BytesN, Env, MuxedAddress, TryFromVal, Vec,
};
use window::{
    decode_window_state, empty_window_state, encode_window_state, WindowError, WindowState,
};

contractmeta!(
    key = "source_repo",
    val = "github:boowenchen/stellar-orbitguard"
);

const INSTANCE_TTL_THRESHOLD: u32 = 17_280; // ~1 day
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400; // ~30 days
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AccountError {
    AlreadyInitialized = 1,
    InvalidLimits = 2,
    InvalidAmount = 3,
    VaultPaused = 4,
    InvalidSignatureCount = 5,
    UnknownSigner = 6,
    InvalidContextCount = 7,
    DisallowedContext = 8,
    DisallowedToken = 9,
    DisallowedFunction = 10,
    InvalidTransferArgs = 11,
    MerchantNotApproved = 12,
    ExceedsMaxPerPayment = 13,
    ExceedsMerchantCap = 14,
    ExceedsHourlyLimit = 15,
    ExceedsDailyLimit = 16,
    InvalidOwner = 17,
    Overflow = 18,
}

/// Exact signature tuple emitted by `@stellar/stellar-sdk` `authorizeEntry`
/// (`Vec<{ public_key: BytesN<32>, signature: BytesN<64> }>`).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSignature {
    pub public_key: BytesN<32>,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountConfig {
    pub owner: Address,
    pub agent_pk: BytesN<32>,
    pub token: Address,
    pub max_per_payment: i128,
    pub hourly_limit: i128,
    pub daily_limit: i128,
    pub paused: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantRule {
    pub enabled: bool,
    pub max_per_payment: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowStatus {
    pub head_slot: u64,
    pub spent_1h: i128,
    pub spent_24h: i128,
    pub remaining_1h: i128,
    pub remaining_24h: i128,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Config,
    Window,
    Merchant(Address),
}

// Governance events (emitted ONLY by owner management calls; NEVER inside `__check_auth`
// so x402 facilitators' `validateSimulationEvents` sees only the SAC token transfer event).
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerchantUpdatedEvent {
    #[topic]
    pub merchant: Address,
    pub enabled: bool,
    pub max_per_payment: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimitsUpdatedEvent {
    pub max_per_payment: i128,
    pub hourly_limit: i128,
    pub daily_limit: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PausedUpdatedEvent {
    pub paused: bool,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentRotatedEvent {
    pub new_agent_pk: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerTransferredEvent {
    #[topic]
    pub previous_owner: Address,
    #[topic]
    pub new_owner: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerWithdrewEvent {
    #[topic]
    pub to: Address,
    pub amount: i128,
}

#[contract]
pub struct OrbitGuardAccount;

#[contractimpl]
impl OrbitGuardAccount {
    /// Atomic constructor prevents initialization front-running and pre-allocates
    /// the fixed-key Persistent `WindowState` entry so the first payment pays zero creation rent.
    pub fn __constructor(
        env: Env,
        owner: Address,
        agent_pk: BytesN<32>,
        token: Address,
        max_per_payment: i128,
        hourly_limit: i128,
        daily_limit: i128,
    ) -> Result<(), AccountError> {
        if owner == env.current_contract_address() {
            return Err(AccountError::InvalidOwner);
        }
        validate_limits(max_per_payment, hourly_limit, daily_limit)?;

        let config = AccountConfig {
            owner,
            agent_pk,
            token,
            max_per_payment,
            hourly_limit,
            daily_limit,
            paused: false,
        };
        env.storage().instance().set(&DataKey::Config, &config);

        let window_state = empty_window_state(&env, env.ledger().timestamp());
        env.storage()
            .persistent()
            .set(&DataKey::Window, &window_state);
        extend_persistent(&env, &DataKey::Window);
        extend_instance(&env);
        Ok(())
    }

    // =========================================================================
    // Owner Governance Functions (Owner can be an ML-DSA-65 PqOwner contract!)
    // =========================================================================

    pub fn approve_merchant(
        env: Env,
        merchant: Address,
        max_per_payment: i128,
    ) -> Result<MerchantRule, AccountError> {
        if max_per_payment <= 0 {
            return Err(AccountError::InvalidAmount);
        }
        let config = load_config(&env);
        config.owner.require_auth();

        let rule = MerchantRule {
            enabled: true,
            max_per_payment,
        };
        let key = DataKey::Merchant(merchant.clone());
        env.storage().persistent().set(&key, &rule);
        extend_persistent(&env, &key);
        extend_instance(&env);

        MerchantUpdatedEvent {
            merchant,
            enabled: true,
            max_per_payment,
        }
        .publish(&env);
        Ok(rule)
    }

    pub fn revoke_merchant(env: Env, merchant: Address) -> Result<MerchantRule, AccountError> {
        let config = load_config(&env);
        config.owner.require_auth();

        let key = DataKey::Merchant(merchant.clone());
        let mut rule: MerchantRule = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(AccountError::MerchantNotApproved)?;
        rule.enabled = false;
        env.storage().persistent().set(&key, &rule);
        extend_persistent(&env, &key);
        extend_instance(&env);

        MerchantUpdatedEvent {
            merchant,
            enabled: false,
            max_per_payment: rule.max_per_payment,
        }
        .publish(&env);
        Ok(rule)
    }

    pub fn update_limits(
        env: Env,
        max_per_payment: i128,
        hourly_limit: i128,
        daily_limit: i128,
    ) -> Result<AccountConfig, AccountError> {
        validate_limits(max_per_payment, hourly_limit, daily_limit)?;
        let mut config = load_config(&env);
        config.owner.require_auth();

        config.max_per_payment = max_per_payment;
        config.hourly_limit = hourly_limit;
        config.daily_limit = daily_limit;
        save_config(&env, &config);

        LimitsUpdatedEvent {
            max_per_payment,
            hourly_limit,
            daily_limit,
        }
        .publish(&env);
        Ok(config)
    }

    pub fn set_paused(env: Env, paused: bool) -> AccountConfig {
        let mut config = load_config(&env);
        config.owner.require_auth();

        config.paused = paused;
        save_config(&env, &config);

        PausedUpdatedEvent { paused }.publish(&env);
        config
    }

    pub fn rotate_agent(env: Env, new_agent_pk: BytesN<32>) -> AccountConfig {
        let mut config = load_config(&env);
        config.owner.require_auth();

        config.agent_pk = new_agent_pk.clone();
        save_config(&env, &config);

        AgentRotatedEvent { new_agent_pk }.publish(&env);
        config
    }

    /// Two-party authorized ownership transfer (requires BOTH current owner and `new_owner`
    /// to authorize, preventing accidental bricking to a dead or mistyped address).
    pub fn transfer_owner(env: Env, new_owner: Address) -> Result<AccountConfig, AccountError> {
        if new_owner == env.current_contract_address() {
            return Err(AccountError::InvalidOwner);
        }
        let mut config = load_config(&env);
        config.owner.require_auth();
        new_owner.require_auth();

        let previous_owner = config.owner.clone();
        config.owner = new_owner.clone();
        save_config(&env, &config);

        OwnerTransferredEvent {
            previous_owner,
            new_owner,
        }
        .publish(&env);
        Ok(config)
    }

    /// Owner sweeps funds out of this Smart Account to any destination.
    /// Does not invoke `__check_auth` because this contract is the direct invoker of `SAC.transfer`.
    pub fn withdraw(env: Env, to: Address, amount: i128) -> Result<i128, AccountError> {
        if amount <= 0 {
            return Err(AccountError::InvalidAmount);
        }
        let config = load_config(&env);
        config.owner.require_auth();

        let self_addr = env.current_contract_address();
        let token_client = token::Client::new(&env, &config.token);
        token_client.transfer(&self_addr, &to, &amount);
        extend_instance(&env);

        OwnerWithdrewEvent { to, amount }.publish(&env);
        Ok(token_client.balance(&self_addr))
    }

    /// Permissionless TTL maintenance for Instance, Window, and specified Merchant entries.
    /// Kept separate from `__check_auth` so agent payments stay well below x402 facilitator fee caps.
    pub fn bump_ttl(env: Env, merchants: Vec<Address>) {
        extend_instance(&env);
        if env.storage().persistent().has(&DataKey::Window) {
            extend_persistent(&env, &DataKey::Window);
        }
        for m in merchants.iter() {
            let key = DataKey::Merchant(m);
            if env.storage().persistent().has(&key) {
                extend_persistent(&env, &key);
            }
        }
    }

    // =========================================================================
    // Read-Only Views
    // =========================================================================

    pub fn get_config(env: Env) -> AccountConfig {
        load_config(&env)
    }

    pub fn get_merchant(env: Env, merchant: Address) -> Option<MerchantRule> {
        env.storage().persistent().get(&DataKey::Merchant(merchant))
    }

    pub fn get_window_status(env: Env) -> Result<WindowStatus, AccountError> {
        let config = load_config(&env);
        let state: WindowState = env
            .storage()
            .persistent()
            .get(&DataKey::Window)
            .unwrap_or_else(|| empty_window_state(&env, env.ledger().timestamp()));
        let mut model = decode_window_state(&state);
        let now = env.ledger().timestamp();
        model.advance(now);
        let (spent_1h, spent_24h) = model.current_usage(now).map_err(map_window_err)?;
        let rem_1h = if config.hourly_limit > spent_1h {
            config.hourly_limit - spent_1h
        } else {
            0
        };
        let rem_24h = if config.daily_limit > spent_24h {
            config.daily_limit - spent_24h
        } else {
            0
        };
        Ok(WindowStatus {
            head_slot: model.head_slot,
            spent_1h,
            spent_24h,
            remaining_1h: rem_1h,
            remaining_24h: rem_24h,
        })
    }
}

#[contractimpl]
impl CustomAccountInterface for OrbitGuardAccount {
    type Signature = Vec<AccountSignature>;
    type Error = AccountError;

    /// Native Soroban Protocol 27–30 authorization hook for autonomous AI agent payments.
    ///
    /// Hard facilitator compatibility invariants:
    /// - Emits ZERO contract events (Coinbase & OpenZeppelin x402 facilitators reject extra events).
    /// - Never re-enters SAC `balance()` (prohibited by Soroban host when SAC is on the call stack).
    /// - Writes only to the pre-allocated fixed-key `DataKey::Window` (zero footprint drift / low fee).
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signatures: Vec<AccountSignature>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), AccountError> {
        if signatures.len() != 1 {
            return Err(AccountError::InvalidSignatureCount);
        }

        let config = load_config(&env);
        if config.paused {
            return Err(AccountError::VaultPaused);
        }

        let sig = signatures.get(0).ok_or(AccountError::InvalidSignatureCount)?;
        if sig.public_key != config.agent_pk {
            return Err(AccountError::UnknownSigner);
        }

        // Ed25519 signature verification over the Soroban host-computed signature_payload.
        env.crypto().ed25519_verify(
            &sig.public_key,
            &signature_payload.into(),
            &sig.signature,
        );

        // Strictly allow a single SAC token transfer context per authorized entry.
        if auth_contexts.len() != 1 {
            return Err(AccountError::InvalidContextCount);
        }
        let ctx = match auth_contexts.get(0).ok_or(AccountError::InvalidContextCount)? {
            Context::Contract(c) => c,
            _ => return Err(AccountError::DisallowedContext),
        };

        if ctx.contract != config.token {
            return Err(AccountError::DisallowedToken);
        }
        if ctx.fn_name != symbol_short!("transfer") {
            return Err(AccountError::DisallowedFunction);
        }
        if ctx.args.len() != 3 {
            return Err(AccountError::InvalidTransferArgs);
        }

        let from = Address::try_from_val(&env, &ctx.args.get(0).unwrap())
            .map_err(|_| AccountError::InvalidTransferArgs)?;
        if from != env.current_contract_address() {
            return Err(AccountError::InvalidTransferArgs);
        }

        // CAP-84 MuxedAddress normalization: accepts G..., C..., M..., and Protocol 30 W...
        // while extracting the canonical Address for allowlist & per-merchant cap lookup.
        let to_muxed = MuxedAddress::try_from_val(&env, &ctx.args.get(1).unwrap())
            .map_err(|_| AccountError::InvalidTransferArgs)?;
        let canonical_to = to_muxed.address();

        let amount = i128::try_from_val(&env, &ctx.args.get(2).unwrap())
            .map_err(|_| AccountError::InvalidTransferArgs)?;
        if amount <= 0 {
            return Err(AccountError::InvalidAmount);
        }
        if amount > config.max_per_payment {
            return Err(AccountError::ExceedsMaxPerPayment);
        }

        let merchant_rule: MerchantRule = env
            .storage()
            .persistent()
            .get(&DataKey::Merchant(canonical_to))
            .ok_or(AccountError::MerchantNotApproved)?;
        if !merchant_rule.enabled {
            return Err(AccountError::MerchantNotApproved);
        }
        if amount > merchant_rule.max_per_payment {
            return Err(AccountError::ExceedsMerchantCap);
        }

        let window_state: WindowState = env
            .storage()
            .persistent()
            .get(&DataKey::Window)
            .unwrap_or_else(|| empty_window_state(&env, env.ledger().timestamp()));
        let mut model = decode_window_state(&window_state);
        model
            .check_and_record(
                env.ledger().timestamp(),
                amount,
                config.hourly_limit,
                config.daily_limit,
            )
            .map_err(map_window_err)?;
        env.storage()
            .persistent()
            .set(&DataKey::Window, &encode_window_state(&env, &model));

        Ok(())
    }
}

fn validate_limits(
    max_per_payment: i128,
    hourly_limit: i128,
    daily_limit: i128,
) -> Result<(), AccountError> {
    if max_per_payment <= 0 || hourly_limit < max_per_payment || daily_limit < hourly_limit {
        return Err(AccountError::InvalidLimits);
    }
    Ok(())
}

fn map_window_err(err: WindowError) -> AccountError {
    match err {
        WindowError::InvalidAmount => AccountError::InvalidAmount,
        WindowError::ExceedsHourlyLimit => AccountError::ExceedsHourlyLimit,
        WindowError::ExceedsDailyLimit => AccountError::ExceedsDailyLimit,
        WindowError::Overflow => AccountError::Overflow,
    }
}

fn load_config(env: &Env) -> AccountConfig {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .expect("uninitialized")
}

fn save_config(env: &Env, config: &AccountConfig) {
    env.storage().instance().set(&DataKey::Config, config);
    extend_instance(env);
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
extern crate std;

#[cfg(test)]
mod test;

#[cfg(test)]
mod attack;

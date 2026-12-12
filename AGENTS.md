# AGENTS.md — Stellar OrbitGuard

Guide for autonomous AI agents and automated evaluators running or integrating **Stellar OrbitGuard**.

## Quick Start (One Command — No Secrets Required)

```bash
npm install
npm run demo
```

This connects to the live deployed **OrbitGuard** Soroban contract on **Stellar Testnet (Protocol 30 "Bell")**, queries the real on-chain policy & balances, proves via live Soroban RPC simulation that rogue merchants, over-cap amounts, and replayed invoice `request_id`s are rejected on-chain, starts a local HTTP 402 (`x402`) merchant API server, verifies a real Testnet `pay_x402` settlement proof against Stellar RPC, and unlocks the paywalled resource.

## Running Automated Tests

- **JavaScript / MCP / HTTP 402 integration tests** (against live Stellar Testnet RPC):
  ```bash
  npm test
  ```
- **Soroban Rust smart contract unit tests**:
  ```bash
  cargo test
  ```
- **Reproducible WASM build** (Protocol 30 / `wasm32v1-none`):
  ```bash
  stellar contract build
  ```

## Connecting via MCP (Model Context Protocol)

Start the stdio JSON-RPC 2.0 MCP server:

```bash
npm run mcp
```

Exposed tools:
1. `orbitguard_status` — Live on-chain policy, remaining daily budget, pause flag, vault & available balances.
2. `orbitguard_check_merchant` — Check if a merchant address is allowlisted and its per-tx cap.
3. `orbitguard_get_receipt` — Fetch immutable on-chain `PaymentReceipt` by ID.
4. `orbitguard_get_escrow` — Fetch on-chain `EscrowRecord` by ID.
5. `orbitguard_simulate_payment` — Pre-flight a `pay_x402` call against Soroban RPC without spending gas.
6. `orbitguard_fetch_x402` — Handle an HTTP 402 challenge end-to-end (pre-flight policy check, optional live signing if `AGENT_SECRET` is set, or proof presentation via `tx_hash`).

## Environment Variables (All Optional — Never Commit Secrets)

- `STELLAR_RPC_URL` (default: `https://soroban-testnet.stellar.org`)
- `ORBITGUARD_CONTRACT_ID` (default: live deployed Testnet contract in `src/config.mjs`)
- `AGENT_SECRET` (optional: only required for `npm run demo:live` or live auto-settlement in `orbitguard_fetch_x402`)

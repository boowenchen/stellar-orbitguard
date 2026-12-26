---
name: orbitguard
description: Safely inspect, pre-flight, and execute autonomous USDC x402 v2 payments from a Stellar Protocol 30 OrbitGuard V3 Smart Account (with on-chain spending limits, CAP-84 muxed merchant allowlists, and a sole NIST FIPS-204 ML-DSA-65 post-quantum owner). Use when an AI agent needs to pay HTTP 402 APIs, check remaining 1h/24h sliding-window budgets, validate merchant addresses, or verify Stellar transactions.
---

# Stellar OrbitGuard V3 — Agent Payment & Policy Skill

OrbitGuard V3 separates **hot AI agent execution** (Ed25519 session key constrained by Soroban `CustomAccountInterface::__check_auth`) from **cold post-quantum treasury governance** (sole `OrbitGuardPqOwner` contract verified via Protocol 30 CAP-87 `ml_dsa_65_verify` with context `orbitguard.pq.v3`).

Even if the agent's Ed25519 key is exposed, the Soroban VM deterministically rejects any attempt to:
- pay an unapproved merchant (`MerchantNotApproved #12`),
- exceed global `max_per_payment` (`#13`) or merchant cap (`#14`),
- exceed the 25-slot 1h burst (`#15`) or 24h sliding window (`#16`),
- call `SAC.approve()`, `SAC.burn()`, or another token contract (`#9`, `#10`),
- submit zero/negative amounts (`#3`), multi-context piggybacks (`#7`), or calls while paused (`#4`),
- escalate to owner governance (`update_limits`, `withdraw`, `approve_merchant`, `rotate_agent`) — rejected by the Soroban Host before entering agent `__check_auth`.

## 1. MCP Server Connection

Start the zero-dependency stdio JSON-RPC 2.0 MCP server (unbound to any single contract):

```json
{
  "mcpServers": {
    "orbitguard": {
      "command": "node",
      "args": ["mcp/server.mjs"],
      "env": {
        "STELLAR_NETWORK": "testnet",
        "ORBITGUARD_ACCOUNT_ID": "<C... Smart Account ID>"
      }
    }
  }
}
```

Security rule:
- **Never** hardcode or log a Stellar `S...` secret key in prompts, code, or git.
- Provide `AGENT_SECRET` only in runtime environment variables when live x402 settlement is authorized.
- When `AGENT_SECRET` is omitted, `orbitguard_simulate_transfer` and `orbitguard_pay_x402` automatically run read-only enforcing pre-flight checks using the deterministic public challenge seed and **never move funds**.

## 2. Standard Agent Workflow for Third-Party x402 v2 APIs

Follow this exact sequence before spending funds:

1. **Check account health and remaining window budget**
   - Call `orbitguard_account_status` with `{ account_id, network }`.
   - Confirm `config.paused === false`, sufficient `balance`, and sufficient `window.remaining_1h` / `window.remaining_24h`.

2. **Verify merchant allowlist & CAP-84 muxed normalization**
   - Call `orbitguard_check_merchant` with `{ merchant, account_id, network }`.
   - Accepts `G...`, `C...`, `M...` (muxed classic account), and Protocol 30 CAP-84 `W...` (muxed contract address).
   - On-chain `__check_auth` extracts the canonical `Address` via `MuxedAddress::try_from_val()?.address()`, so dynamic per-invoice `W...` / `M...` destinations share the canonical merchant's allowlist entry and `max_per_payment` cap.

3. **Pre-flight the transfer in enforcing mode (optional explicit check)**
   - Call `orbitguard_simulate_transfer` with `{ to, amount, account_id, network }`.
   - Inspect `category`:
     - `ALLOWED`: real Ed25519 signature passed `__check_auth`.
     - `CONTRACT_BLOCKED`: policy rule triggered (read `contractError.code` and `contractError.name`).
     - `HOST_BLOCKED`: Soroban Host rejected auth/crypto (e.g., wrong signer or owner-only function).
     - `RPC_ERROR`: network/infrastructure issue (retry or inspect RPC; never treat as policy block).

4. **Execute or dry-run the HTTP 402 payment**
   - Call `orbitguard_pay_x402` with `{ url, method?, headers?, body?, account_id?, network?, dry_run? }`.
   - The tool probes `url`, parses `PAYMENT-REQUIRED` (x402 v2), pre-flights `SAC.transfer` in enforcing mode, and if permitted and `AGENT_SECRET` is configured (with `dry_run !== true`), builds a standard `@x402/stellar` `ExactStellarScheme` payload using `createOrbitGuardX402Signer`, retries with `PAYMENT-SIGNATURE`, and returns the HTTP 200 body plus decoded `PAYMENT-RESPONSE`.

5. **Verify settlement finality**
   - Call `orbitguard_verify_tx` with `{ tx_hash, network }`.
   - Checks Soroban RPC first and falls back to Horizon automatically if the transaction is older than the RPC retention window.

## 3. Programmatic Node.js SDK Usage (`@x402/fetch` + `@x402/stellar`)

```js
import { Keypair } from "@stellar/stellar-sdk";
import { createOrbitGuardX402Fetch } from "./src/orbitguard-v3-client.mjs";

const agentKp = Keypair.fromSecret(process.env.AGENT_SECRET);
const { fetchWithPayment } = createOrbitGuardX402Fetch({
  smartAccountId: process.env.ORBITGUARD_ACCOUNT_ID,
  agentKp,
  caip2Network: "stellar:testnet",
  rpcUrl: "https://soroban-testnet.stellar.org",
  horizonUrl: "https://horizon-testnet.stellar.org",
});

// Works against any standard third-party x402 v2 merchant API
const response = await fetchWithPayment("https://merchant.example/paid-endpoint");
const data = await response.json();
```

## 4. On-Chain Error Codes (`OrbitGuardAccount`)

| Code | Name | Meaning |
|---:|---|---|
| 3 | `InvalidAmount` | Amount is `<= 0` |
| 4 | `VaultPaused` | Owner enabled emergency pause |
| 5 | `InvalidSignatureCount` | Must supply exactly 1 Ed25519 signature |
| 6 | `UnknownSigner` | Signer public key does not match `config.agent_pk` |
| 7 | `InvalidContextCount` | Multi-call piggybacking blocked (`auth_contexts.len() != 1`) |
| 8 | `DisallowedContext` | Only `Context::Contract` is permitted |
| 9 | `DisallowedToken` | Target contract is not `config.token` |
| 10 | `DisallowedFunction` | Only `SAC.transfer` is permitted (`approve` / `burn` blocked) |
| 11 | `InvalidTransferArgs` | Invalid `(from, to, amount)` arguments or wrong `from` |
| 12 | `MerchantNotApproved` | Canonical merchant is not enabled on the allowlist |
| 13 | `ExceedsMaxPerPayment` | Exceeds global `max_per_payment` |
| 14 | `ExceedsMerchantCap` | Exceeds merchant's `max_per_payment` |
| 15 | `ExceedsHourlyLimit` | Exceeds 1-hour sliding window cap |
| 16 | `ExceedsDailyLimit` | Exceeds 24-hour sliding window cap |

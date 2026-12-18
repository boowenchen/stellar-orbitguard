# Stellar OrbitGuard

[![CI](https://github.com/boowenchen/stellar-orbitguard/actions/workflows/ci.yml/badge.svg)](https://github.com/boowenchen/stellar-orbitguard/actions/workflows/ci.yml)
[![Live Control Plane](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-f5b942?logo=stellar)](https://boowenchen.github.io/stellar-orbitguard/)
[![Protocol 30](https://img.shields.io/badge/Stellar%20Soroban-Protocol%2030%20%22Bell%22-2dd4bf)](https://stellar.expert/explorer/testnet/contract/CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4)

**On-chain spending policy vault, merchant allowlist, escrow, HTTP 402 (`x402`) payment guard, MCP server, and live zero-backend control plane for autonomous AI agents on Stellar Soroban (Protocol 30 "Bell").**

> **Live Interactive Control Plane (Zero Backend · Zero Private Keys):** **[https://boowenchen.github.io/stellar-orbitguard/](https://boowenchen.github.io/stellar-orbitguard/)**
> Reads live Stellar Testnet state directly from `https://soroban-testnet.stellar.org` and runs live Soroban VM `simulateTransaction` checks in the browser (Valid `x402` → HTTP 200, Over-Limit Spend → `#7`/`#8`, Unlisted Merchant Drain → `#6`, Replay Attack → `#10`).

Built for **Stellar Hacks: Full Orbit** — addressing the core safety gap in agentic payments: giving AI agents real autonomous spending power over x402 / MPP APIs while cryptographically enforcing human-defined caps on-chain so a hallucinating or prompt-injected agent cannot drain funds.

---

## Live Control Plane & Demo Walkthrough

- **Interactive Zero-Backend Control Plane**: [https://boowenchen.github.io/stellar-orbitguard/](https://boowenchen.github.io/stellar-orbitguard/)
- **90-Second Video Walkthrough (1080p)**: [Watch on YouTube](https://youtu.be/zP3goq6MBO8) · [Download MP4 (`v1.0.0`)](https://github.com/boowenchen/stellar-orbitguard/releases/tag/v1.0.0)

### Live On-Chain Policy Telemetry & `x402` Settlement Receipts

![Stellar OrbitGuard Live Soroban Testnet Control Plane](docs/screenshots/dashboard-live.png)

*Live read from Stellar Testnet RPC (`CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4`): 226.5 XLM SAC vault balance, 50 XLM/tx and 150 XLM/day caps, allowlisted merchant policy (`40 XLM/tx`), immutable `PaymentReceipt #1` & `PaymentReceipt #2` (`x402` live settlement), and `Escrow #1` (`RELEASED`).*

### Live Soroban VM Attack Interception (`simulateTransaction` + MCP Trace)

![Stellar OrbitGuard Adversarial AI Attack Interception](docs/screenshots/attack-interception.png)

*Live Soroban VM rejection of a prompt-injected 160 XLM spend attempt: on-chain `Error(Contract, #7) · ExceedsPerTxLimit` alongside the corresponding MCP `orbitguard_simulate_payment` JSON-RPC trace (`status: 403`, `blockedByOrbitGuard: true`, `fundsMoved: "0 XLM"`).*

---

## What It Does & Who It Is For

- **For AI Agent Operators & Treasury Owners**: Deposit Stellar Asset Contract (SAC) tokens (native XLM, USDC, EURC, etc.) into a Soroban policy vault, set a hard `per_tx_limit`, rolling UTC-day `daily_limit`, and per-merchant allowlist caps, rotate agent keys without moving funds, and trigger an instant on-chain kill-switch (`set_paused`).
- **For Autonomous AI Agents (via MCP)**: Connect any MCP-compatible agent (Claude, Cursor, Codex, custom runtimes) to `mcp/server.mjs` to inspect remaining daily budget, check merchant approvals, pre-flight simulate payments against Soroban RPC, and settle HTTP 402 paywalled resources with SHA-256 `request_id` replay protection.
- **For API & Compute Merchants**: Serve HTTP `402 Payment Required` challenges and verify settlement receipts trustlessly against Stellar Soroban RPC (`getTransaction`), or lock funds in timed escrows (`create_escrow` → `release_escrow` / `refund_escrow`) for async compute tasks.

---

## Architecture

```text
Human Owner (cold key)                 Autonomous AI Agent (hot key)
   │ init / deposit / approve_merchant       │ MCP stdio (mcp/server.mjs)
   │ update_limits / set_paused / withdraw   │ 1. GET /api/oracle/xlm-usd -> HTTP 402
   ▼                                         │ 2. Pre-flight simulatePayX402()
┌────────────────────────────────────────────┴──────────────────────────────┐
│           OrbitGuard Soroban Contract (Protocol 30 "Bell")                │
│  • Role separation: owner.require_auth() vs agent.require_auth()          │
│  • Hard guards: !paused, merchant allowlist + merchant cap, per-tx cap,   │
│    UTC daily budget rollover, SHA-256 request_id replay protection        │
│  • SAC Custody: holds & settles XLM / USDC / EURC via token::Client       │
│  • Immutable PaymentReceipts + Timed Escrow (release / auto-refund)       │
└────────────────────────────────────┬──────────────────────────────────────┘
                                     │ 3. Retry with X-402-Tx-Hash
                                     ▼
                  HTTP 402 Merchant Server (demo/x402-merchant-server.mjs)
                  Verifies Soroban tx & PaymentReceipt via Stellar RPC -> 200 OK
```

---

## Verified Stellar Testnet Deployment (Protocol 30 "Bell")

- **Network**: Stellar Testnet (`Test SDF Network ; September 2015`)
- **Contract ID**: [`CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4`](https://stellar.expert/explorer/testnet/contract/CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4) ([Stellar Lab](https://lab.stellar.org/r/testnet/contract/CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4))
- **WASM Hash**: `2f6524bd6e3982ffaa6135a4078c596ee5c4f6be06cfd0629a8e06e78006641f` (19,583 bytes optimized via `stellar-cli 30.0.1` + `soroban-sdk 30.0.0`)
- **Asset (Native XLM SAC)**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Demo Owner**: `GCEVYYVLL5I6WYSW2INOQCWZM64C6DMSKUQCJVAFUQBEWUSHATJPQVJ6`
- **Demo Agent**: `GDLJEFL5AFRG2ZB5DJDE5M6AC7QLPFHVC5PMYAX34SLDRPICVMLXZGL3`
- **Demo Merchant**: `GBQUM6AI2WOP6YAOREVYUQ5KQ7ZP5VXXNRPW2ECXA4HYSV6SLGP4NU4A`

### On-Chain Verification Transactions

| Step | Action | Ledger | Verified Testnet Transaction Hash |
| --- | --- | --- | --- |
| 1 | Upload WASM | — | [`2f38447eb1bc...794905b`](https://stellar.expert/explorer/testnet/tx/2f38447eb1bc32deddba7cdeb1f495b9b63671d74a8d9a8e3eed6c726794905b) |
| 2 | Deploy Contract | — | [`32af8764ab44...91f71b0`](https://stellar.expert/explorer/testnet/tx/32af8764ab4481e22cbdc4c0de088ffe726258d62ee42e4e9b1b6f0ac91f71b0) |
| 3 | `init` (50 XLM/tx, 150 XLM/day) | `6210521` | [`df100a8492b2...1df9242`](https://stellar.expert/explorer/testnet/tx/df100a8492b2fc8fe9f53306d6a5cb419612929a6ea10087c754d6edb1df9242) |
| 4 | `deposit` (250 XLM) | `6210522` | [`797a1bc6adcd...e4b81f5`](https://stellar.expert/explorer/testnet/tx/797a1bc6adcd371239653317bf4c88521c216de8e9de9c8b698deff9be4b81f5) |
| 5 | `approve_merchant` (40 XLM cap) | `6210523` | [`628546a3a644...18fcaef`](https://stellar.expert/explorer/testnet/tx/628546a3a6440f2c3991d7d78b6cc8ec33ffb8a354725a0d819c3b87b18fcaef) |
| 6 | `pay_x402` (12.5 XLM + Receipt #1) | `6210524` | [`09b1caddb30a...a6c7d32`](https://stellar.expert/explorer/testnet/tx/09b1caddb30ab425e5b39ebabd6d44bae69307f870d9102bfa083a2f0a6c7d32) |
| 7 | `create_escrow` (10 XLM, 1h TTL) | `6210525` | [`9ec19d734320...0e32cd5`](https://stellar.expert/explorer/testnet/tx/9ec19d734320cc324a61da6d07413a2b80a9f8d600f606716e700a0ee0e32cd5) |
| 8 | `release_escrow` (Escrow #1) | `6210526` | [`77dde7609c7c...c819704`](https://stellar.expert/explorer/testnet/tx/77dde7609c7cc6d31e806da15584ca19c96ebedb0582e30cc57485af2c819704) |
| 9 | `pay_x402` (1 XLM + Receipt #2, 2026-12-15 live demo) | `6264554` | [`e7b103e8b92c...01d7f99`](https://stellar.expert/explorer/testnet/tx/e7b103e8b92c5bfa9071eee88a2c63dcbc3ee36c86bc177963324c1d901d7f99) |

---

## How to Run

### Prerequisites

- **Node.js 22.12+** (tested on Node 24)
- Optional (for compiling/testing the Soroban Rust contract): **Rust + `wasm32v1-none` target + Stellar CLI 30.0.1**

### 1. One-Command Live Testnet Demo (Zero Secrets Required)

```bash
npm install
npm run demo
```

What `npm run demo` executes live against Stellar Testnet:
1. Reads live policy configuration, daily remaining budget, and vault balances from `CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4`.
2. Reads the allowlisted merchant rule and immutable on-chain `PaymentReceipt #1`.
3. Simulates three attack/violation payloads directly against Soroban Testnet RPC and verifies typed on-chain rejection:
   - Unapproved merchant → `MerchantNotApproved` (`Error(Contract, #6)`)
   - Over merchant cap (45 XLM > 40 XLM) → `ExceedsMerchantCap` (`Error(Contract, #8)`)
   - Duplicate invoice `request_id` → `DuplicateRequestId` (`Error(Contract, #10)`)
4. Boots the local HTTP 402 merchant server (`demo/x402-merchant-server.mjs`), receives `HTTP 402 Payment Required`, presents the verified Testnet `pay_x402` tx hash, verifies it trustlessly against Stellar RPC, and unlocks `HTTP 200 OK`.
5. Inspects on-chain `Escrow #1` (`Released`).

To broadcast a **brand-new** live Testnet payment during the demo (using your own funded agent key):

```bash
AGENT_SECRET=S... npm run demo:live
```

### 2. Run Automated Tests

```bash
# Node.js / MCP / HTTP 402 / Live Testnet RPC integration tests
npm test

# Soroban Rust smart contract unit tests (5 comprehensive policy & escrow suites)
cargo test

# Reproducible WASM build
stellar contract build
```

### 3. Run the MCP Server for AI Agents

```bash
npm run mcp
```

Example MCP client configuration (`claude_desktop_config.json` / Cursor / Antigravity):

```json
{
  "mcpServers": {
    "stellar-orbitguard": {
      "command": "node",
      "args": ["mcp/server.mjs"],
      "env": {
        "ORBITGUARD_CONTRACT_ID": "CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4"
      }
    }
  }
}
```

### Environment Variables (All Optional)

| Variable | Default | Purpose |
| --- | --- | --- |
| `STELLAR_RPC_URL` | `https://soroban-testnet.stellar.org` | Soroban JSON-RPC endpoint |
| `ORBITGUARD_CONTRACT_ID` | `CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4` | Deployed OrbitGuard contract ID |
| `AGENT_SECRET` | *(unset)* | Optional agent secret key for live signing (`demo:live` / `orbitguard_fetch_x402`) |
| `PORT` | `4020` | Port when running `npm run merchant` standalone |

---

## Scope & Honest Status

- **Finished & Verified Live on Testnet**: Complete Soroban Rust contract (`soroban-sdk 30.0.0`, 20 exported functions, 5 Rust unit test suites), live Protocol 30 Testnet deployment + 9 verified lifecycle transactions (re-verified via live `demo:live` x402 settlement at ledger `6264554`, Receipt #2), `@stellar/stellar-sdk 17.4.0` client with typed error decoding, runnable HTTP 402 merchant verification server, cross-platform stdio JSON-RPC 2.0 MCP server (6 tools), zero-backend live GitHub Pages Control Plane (`docs/index.html` → [https://boowenchen.github.io/stellar-orbitguard/](https://boowenchen.github.io/stellar-orbitguard/)), GitHub Actions CI (`.github/workflows/ci.yml`), and automated integration test suite (`npm test` 5/5 + `cargo test` 5/5 passing).
- **Not Included / Future Work**: Multi-sig/passkey owner signing (can be layered directly on top of the `owner` address using Stellar Smart Account Kit). The demo merchant oracle payload (`XLM/USD`) is static sample JSON served after real on-chain Soroban tx verification.

## License

MIT — see [LICENSE](./LICENSE).

# Stellar OrbitGuard V3

**The AI Agent Smart Account You Can Hand the Private Key To.**

[![Live Break-the-Vault Arena](https://img.shields.io/badge/Live_Arena-Break--the--Vault-2563EB?style=flat-square)](https://boowenchen.github.io/stellar-orbitguard/)
[![103s Demo Video](https://img.shields.io/badge/Demo_Video-103s_Walkthrough-DC2626?style=flat-square)](https://youtu.be/NUXVjUDRel0)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar_Soroban-Protocol_30-0F172A?style=flat-square)](https://stellar.org)
[![Mainnet $5 USDC Challenge](https://img.shields.io/badge/Mainnet_Challenge-$5_Circle_USDC_Live-16A34A?style=flat-square)](https://stellar.expert/explorer/public/contract/CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM)

> **Judge 30-Second Proof:** Watch the **[103-Second Walkthrough (YouTube)](https://youtu.be/NUXVjUDRel0)**, open the zero-wallet **[Break-the-Vault Judge Arena](https://boowenchen.github.io/stellar-orbitguard/)**, or run `npm run judge` (Testnet) / `npm run judge:mainnet` (Mainnet). Every button signs a real Ed25519 Soroban authorization entry using a publicly derived agent signer and submits it to live Soroban RPC in `authMode: "enforce"`.

---

## Live Protocol 30 Deployments (Audited WASMs · Zero Secrets in Git)

| Network | Contract / Proof | Live Address / Transaction Hash |
|---|---|---|
| **Mainnet (`stellar:pubnet`)** | **Smart Account (`$5.00` Circle USDC Live)** | [`CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM`](https://stellar.expert/explorer/public/contract/CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM) |
| **Mainnet** | **Sole Cold Owner (`OrbitGuardPqOwner`, 1,952 B ML-DSA-65)** | [`CCWLPDGRY7SNXA7GADXF4XR4LHADEXAP2ZR5O4H7DTP2H6LFFFTSWTVJ`](https://stellar.expert/explorer/public/contract/CCWLPDGRY7SNXA7GADXF4XR4LHADEXAP2ZR5O4H7DTP2H6LFFFTSWTVJ) |
| **Mainnet** | `$5.00 Circle USDC` Vault Funding TX | [`ebfdb80ef620…0866a720`](https://stellar.expert/explorer/public/tx/ebfdb80ef62050ffba1b705d44b2d9071a5eb2ce047fd4f32a178ccb0866a720) |
| **Mainnet** | ML-DSA-65 Cold Governance (`approve_merchant`, 3.94M CPU / 0.99% limit) | [`8b44f3e71b7f…d1d39280`](https://stellar.expert/explorer/public/tx/8b44f3e71b7f2c621531790cd1d260fef5eb080f70ea8b82f2db5569d1d39280) |
| **Mainnet** | ML-DSA-65 Cold Recovery (`set_paused → withdraw $0.01 → unpause`) | [`6153287356d7…5f862d03`](https://stellar.expert/explorer/public/tx/6153287356d7377dacc0a8f149377df73eb6eb43d29256b118d016365f862d03) |
| **Testnet (`stellar:testnet`)** | **Smart Account (`14.96` USDC Arena)** | [`CBR73E62ZO7M4HKGEABRYK4IJWZNKQNCYRDBMUSTDROMWVCOE6GTDCBZ`](https://stellar.expert/explorer/testnet/contract/CBR73E62ZO7M4HKGEABRYK4IJWZNKQNCYRDBMUSTDROMWVCOE6GTDCBZ) |
| **Testnet** | **Sole Cold Owner (`OrbitGuardPqOwner`, 1,952 B ML-DSA-65)** | [`CDXFUZWCIYMRYYB5PZUP4SNDV5UQ2MHMJWHJJVUNGKDBWBIKZXTHJTXB`](https://stellar.expert/explorer/testnet/contract/CDXFUZWCIYMRYYB5PZUP4SNDV5UQ2MHMJWHJJVUNGKDBWBIKZXTHJTXB) |
| **Testnet** | **Paid Official SDF `stellar.org/x402-demo` (HTTP 402 → 200)** | [`fc3ecd862b25…575f09c`](https://stellar.expert/explorer/testnet/tx/fc3ecd862b25baf5b42448dfdae7a5bd492d8cd40e43231485335fe7f575f09c) |
| **Testnet** | Official **Coinbase `x402.org`** Facilitator Gasless Settlement | [`84aaba32445f…a87b78116`](https://stellar.expert/explorer/testnet/tx/84aaba32445ff264269c5cfd4213ddd3521f7f776cf4984d90c084da87b78116) |
| **Testnet** | Official **OpenZeppelin Channels** Facilitator Gasless Settlement | [`1b3b6c3845e4…ea27e017f`](https://stellar.expert/explorer/testnet/tx/1b3b6c3845e4f9bf4ce6718900b351d263767f66df5a3b569665dbaea27e017f) |
| **Testnet** | **CAP-84 `MuxedAddress`** Canonical Settlement | [`f2b8533f86a0…06363f33`](https://stellar.expert/explorer/testnet/tx/f2b8533f86a08d570a43b939a96fd0d2b298f546a13b7252a1a5faf906363f33) |

**Deterministic Public Challenge Agent Signers (Zero Secrets in Git):**
- **Testnet:** `SHA-256("ORBITGUARD-V3-PUBLIC-CHALLENGE-TESTNET")` → `GBMKDKGCD2JPL3UDDSYKQ5ZRR7NVMPMCUNKNRFSSU5WWF6HOTLKWSBW2`
- **Mainnet:** `SHA-256("ORBITGUARD-V3-PUBLIC-CHALLENGE-MAINNET")` → `GA6VTVHIM3OJBEDXHUWYPEY7U4OK6UJKOKNVE4H5NSQIXAPY2D6F5X3J` (`max_per_payment = 0.00001 USDC`, `hourly = daily = 0.10 USDC`, allowlisted exclusively to our independent self-controlled loopback merchant)

**Audited Protocol 30 Optimized WASM SHA-256 Hashes:**
- `orbitguard_account.wasm` (`18,956` bytes): `ac7ab562bdf3ee8b9fca84d214280b4c897de216c4fa8e7a677c05d147fc861e`
- `orbitguard_pq_owner.wasm` (`4,800` bytes): `38cd3e45d57ad2f0b9765297a79ac49bb1dd9a47b09155cc9648d5ea0f0d92fe`

---

## Why OrbitGuard V3 Exists

Autonomous AI agents paying for APIs via **HTTP 402 (`x402`)** face a fundamental custody dilemma:
1. Give an agent a normal Stellar `G...` Ed25519 key → one prompt injection or compromised tool call can drain 100% of the wallet via `SAC.transfer`, `SAC.approve`, or `SAC.burn`.
2. Wrap payments inside a custom escrow/proxy contract → breaks standard `@x402/stellar` facilitators (`x402.org`, OpenZeppelin Channels) that inspect strict SAC `transfer()` auth trees.

**OrbitGuard V3 solves both natively at the Soroban Protocol 30 `CustomAccountInterface::__check_auth` layer:**
- **Zero-Event Native x402 Compatibility:** Emits **0 contract events** inside `__check_auth`, keeping total simulation events `<= 1` and transaction resource fees at **`17,270` stroops (`0.001727 XLM`)** on Testnet / **`17,821` stroops** on Mainnet — directly accepted by **Coinbase `x402.org`**, **OpenZeppelin Channels**, and **SDF's live `https://stellar.org/x402-demo/api/protected/testnet`** with zero custom facilitator or merchant changes.
- **Strict `<= 1.00×L` 25-Bucket Ring Sliding Window:** Fixed 400-byte persistent `DataKey::Window` (`25 × i128` hourly buckets + 2-slot 1h cap) eliminates fixed-epoch 2× boundary burst attacks and linear-weighting `1.999×L` boundary counterexamples, with O(1) dust-DoS immunity.
- **CAP-84 Canonical `MuxedAddress` Allowlist:** Normalizes `G...`, `C...`, `M...`, and Protocol 30 `W...` muxed addresses via `MuxedAddress::address()` so invoice memo IDs work without allowlist bypasses.
- **Sole NIST FIPS-204 ML-DSA-65 Cold Owner:** `OrbitGuardPqOwner` (60 lines) uses Protocol 30 `ml_dsa_65_verify` with domain separation context `orbitguard.pq.v3` (`3.94M` CPU instructions = **0.99%** of the 400M Soroban CPU budget, `4.1 KB` TX = **3.1%** of the 132 KB limit). Zero Ed25519 owner backdoor; `transfer_owner` requires 2-party authorization from both old and new owners.

---

## 4 Verified Engineering Differences vs. OpenZeppelin `stellar-contracts` (`main`)

| Capability | OpenZeppelin `stellar-contracts` (`main`) | Stellar OrbitGuard V3 |
|---|---|---|
| **1. CAP-84 `MuxedAddress` Allowlist** | Checks raw `Address` arguments; does not canonicalize `MuxedAddress` (`M…` / `W…`) before allowlist lookup | Explicitly extracts `MuxedAddress::address()` inside `__check_auth` so one canonical entry covers all invoice memos |
| **2. Strict `<= 1.00×L` Sliding Window** | `spending_limit` policy uses a rolling ledger-window sum; no built-in dual 1h + 24h full-weight ring buffer | Fixed 25-bucket ring (`window.rs`) enforcing strict `cur + prev <= hourly_limit` and `sum(25 buckets) <= daily_limit` with 256-case `proptest` |
| **3. Native Zero-Event x402 `__check_auth`** | Policy hooks emit contract events on enforcement, conflicting with official x402 facilitator `events.length <= 1` checks | Zero events in `__check_auth`; verified live on Coinbase `x402.org`, OpenZeppelin Channels, and `stellar.org/x402-demo` |
| **4. Sole FIPS-204 ML-DSA-65 Cold Owner** | Classic Ed25519 / Secp256r1 / WebAuthn signers | Dedicated 60-line Protocol 30 `ml_dsa_65_verify` cold owner contract (`orbitguard.pq.v3`) with zero Ed25519 admin fallback |

---

## Academic & Security Foundations

Our threat model and spending-window invariants directly implement countermeasures from peer-reviewed agent-security research:
1. **Prompt-to-Wallet Exfiltration & Privilege Escalation:** Strict function allowlist (`SAC.transfer` only; `approve`, `burn`, `transfer_from`, secondary tokens, and governance calls rejected at `__check_auth` / Soroban Host layer) — addressing indirect prompt injection tool hijacking (*Greshake et al.*, arXiv:2302.12173; *Zhan et al. InjecAgent*, arXiv:2403.02691).
2. **Bounded Autonomous Spending Under Compromised Hot Keys:** Formal separation between bounded hot-agent execution authority and offline post-quantum cold sovereignty (*NIST FIPS 204 ML-DSA-65*, 2024; strict `<= 1.00×L` 25-bucket full-weight window defeating boundary-clustering double spends).
3. **Zero-Mock Real-Signature Verification:** All **30 Rust tests** (25 `orbitguard-account` + 5 `orbitguard-pq-owner`, including 19 adversarial attack suites + 256-case `proptest`) execute with real Ed25519 & ML-DSA-65 signatures and **zero `mock_all_auths()`** on any contract call.

---

## Quickstart & Verification (< 60s, Zero Secrets)

```bash
# 1. Install dependencies & run offline unit tests (includes zero-secret S... repo scan)
npm ci
npm test

# 2. Verify live Testnet deployment (16/16 checks: 6 signed attacks + control + 7 on-chain receipts)
npm run judge

# 3. Verify live Mainnet $5 USDC Challenge vault (12/12 checks, zero fee, zero drain)
npm run judge:mainnet

# 4. Run all 30 real-signature Rust + ML-DSA-65 + proptest tests & Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 5. Start unbound x402 MCP server (5 tools; compatible with Claude / Cursor / Codex)
npm run mcp
```

See [`skills/orbitguard/SKILL.md`](./skills/orbitguard/SKILL.md) for standard `agentskills.io` agent integration instructions.

---

## Honest Known Limits

- **Authorized-Merchant Slow Drip:** Because the public challenge signer is intentionally exposed, anyone holding it could theoretically spend up to `0.10 USDC / 24h` **only** to our own allowlisted loopback merchant (`0.00001 USDC` per tx = 10,000 txs/day). They can never redirect a single stroop to any external address or exceed the daily window; cold ML-DSA-65 `set_paused(true)` halts all agent spend in O(1).
- **Front-Running `withdraw()` Without Pause:** Before executing a full cold `withdraw()`, the cold owner should always call `set_paused(true)` first (as implemented and proved on-chain in our deployment script) so an active agent cannot race a 1-stroop spend that causes insufficient balance.
- **Persistent TTL Renewal:** Standard Soroban state archival requires periodic `ExtendFootprintTTL` (or permissionless `bump_ttl`) for long-lived vaults; archived entries fail closed and never reset spending windows.
- **Legacy Archive Notice:** An earlier pre-window prototype (`v1-legacy-vault`) is preserved on git tag `v1-legacy-vault` for transparency and is excluded from this V3 submission; all V3 Rust contracts, WASMs, tests, SDK, MCP server, and UI were written clean-room for Stellar Protocol 30 during the submission window.

---

## Repository Structure

```text
contracts/
  orbitguard-account/   # Protocol 30 Smart Account (__check_auth + 25-bucket window + 25 real-sig tests)
  orbitguard-pq-owner/  # 60-line sole NIST FIPS-204 ML-DSA-65 cold owner (+ 5 real-sig tests)
src/
  config.mjs            # Network configs, 18 AccountError decoders, domain constants
  orbitguard-v3-client.mjs # @stellar/stellar-sdk@17.5 + @x402/stellar + @noble/post-quantum SDK
mcp/
  server.mjs            # Unbound stdio JSON-RPC 2.0 MCP server (5 tools)
skills/
  orbitguard/SKILL.md   # Standard agentskills.io skill definition
docs/
  index.html, arena.css, arena.js, deployments.json # Light Slate-Paper Judge Arena (GitHub Pages)
demo/
  run-judge.mjs         # One-command <60s zero-secret Testnet & Mainnet verifier
scripts/
  deploy-v3.mjs         # Audited persist-before-deploy + Gate-2 cold-recovery deployment script
test/
  v3-unit.test.mjs      # 8 deterministic Node unit tests + zero-secret repo scan
```

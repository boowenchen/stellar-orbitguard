# Stellar OrbitGuard V3

**The AI Agent Smart Account You Can Hand the Private Key To.**

[![Live Break-the-Vault Arena](https://img.shields.io/badge/Live_Arena-Break--the--Vault-2563EB?style=flat-square)](https://boowenchen.github.io/stellar-orbitguard/)
[![Demo Video](https://img.shields.io/badge/Demo_Video-106s_Walkthrough-DC2626?style=flat-square)](https://youtu.be/ZvvEtq7klPE)
[![Stellar Protocol 30](https://img.shields.io/badge/Stellar_Soroban-Protocol_30-0F172A?style=flat-square)](https://stellar.org)
[![Mainnet $5 USDC Challenge](https://img.shields.io/badge/Mainnet_Challenge-$5_Circle_USDC_Live-16A34A?style=flat-square)](https://stellar.expert/explorer/public/contract/CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM)

> **Judge 30-Second Proof:** Watch the **[106-Second Walkthrough (YouTube)](https://youtu.be/ZvvEtq7klPE)**, open the zero-wallet **[Break-the-Vault Judge Arena](https://boowenchen.github.io/stellar-orbitguard/)**, or run `npm run judge` (Testnet) / `npm run judge:mainnet` (Mainnet). Every button derives the public Ed25519 challenge signer in-browser, signs a real Soroban authorization entry, and verifies rejection via live Soroban RPC (`simulateTransaction` in `authMode: "enforce"`).

---

## Live Protocol 30 Deployments (Zero Secrets in Git)

| Network | Contract / Proof | Live Address / Transaction Hash |
|---|---|---|
| **Mainnet (`stellar:pubnet`)** | **Smart Account (`$5.00` Circle USDC Live)** | [`CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM`](https://stellar.expert/explorer/public/contract/CBGZ2VEWKEQYB5Y2PCMFXGSOQ6FKFVNMN3LF7ZGERZ6HMBVSDBQ2IDEM) |
| **Mainnet** | **Sole Cold Owner (`OrbitGuardPqOwner`, 1,952 B ML-DSA-65)** | [`CCWLPDGRY7SNXA7GADXF4XR4LHADEXAP2ZR5O4H7DTP2H6LFFFTSWTVJ`](https://stellar.expert/explorer/public/contract/CCWLPDGRY7SNXA7GADXF4XR4LHADEXAP2ZR5O4H7DTP2H6LFFFTSWTVJ) |
| **Mainnet** | **Live Mainnet Agent Payment (`0.00001 USDC` via `__check_auth`, `12,762` stroops settled)** | [`b638e08e3f79…a8847131`](https://stellar.expert/explorer/public/tx/b638e08e3f79311fabae4ae565df2c66f1d240f0bffb61f2aa7f3e81a8847131) |
| **Mainnet** | `$5.00 Circle USDC` Vault Funding TX | [`ebfdb80ef620…0866a720`](https://stellar.expert/explorer/public/tx/ebfdb80ef62050ffba1b705d44b2d9071a5eb2ce047fd4f32a178ccb0866a720) |
| **Mainnet** | ML-DSA-65 Cold Governance (`approve_merchant`, 3.94M CPU / 0.99% limit) | [`8b44f3e71b7f…d1d39280`](https://stellar.expert/explorer/public/tx/8b44f3e71b7f2c621531790cd1d260fef5eb080f70ea8b82f2db5569d1d39280) |
| **Mainnet** | ML-DSA-65 Cold Recovery (`set_paused → withdraw $0.01 → unpause`) | [`6153287356d7…5f862d03`](https://stellar.expert/explorer/public/tx/6153287356d7377dacc0a8f149377df73eb6eb43d29256b118d016365f862d03) |
| **Testnet (`stellar:testnet`)** | **Smart Account (`14.96` USDC Arena)** | [`CBR73E62ZO7M4HKGEABRYK4IJWZNKQNCYRDBMUSTDROMWVCOE6GTDCBZ`](https://stellar.expert/explorer/testnet/contract/CBR73E62ZO7M4HKGEABRYK4IJWZNKQNCYRDBMUSTDROMWVCOE6GTDCBZ) |
| **Testnet** | **Sole Cold Owner (`OrbitGuardPqOwner`, 1,952 B ML-DSA-65)** | [`CDXFUZWCIYMRYYB5PZUP4SNDV5UQ2MHMJWHJJVUNGKDBWBIKZXTHJTXB`](https://stellar.expert/explorer/testnet/contract/CDXFUZWCIYMRYYB5PZUP4SNDV5UQ2MHMJWHJJVUNGKDBWBIKZXTHJTXB) |
| **Testnet** | **Paid Official SDF `stellar.org/x402-demo` (HTTP 402 → 200, `12,382` stroops)** | [`fc3ecd862b25…575f09c`](https://stellar.expert/explorer/testnet/tx/fc3ecd862b25baf5b42448dfdae7a5bd492d8cd40e43231485335fe7f575f09c) |
| **Testnet** | Official **Coinbase `x402.org`** Facilitator Settlement (`12,382` stroops) | [`84aaba32445f…a87b78116`](https://stellar.expert/explorer/testnet/tx/84aaba32445ff264269c5cfd4213ddd3521f7f776cf4984d90c084da87b78116) |
| **Testnet** | Official **OpenZeppelin Channels** Facilitator Settlement (`12,382` stroops) | [`1b3b6c3845e4…ea27e017f`](https://stellar.expert/explorer/testnet/tx/1b3b6c3845e4f9bf4ce6718900b351d263767f66df5a3b569665dbaea27e017f) |
| **Testnet** | **CAP-84 `MuxedAddress`** Canonical Settlement | [`f2b8533f86a0…06363f33`](https://stellar.expert/explorer/testnet/tx/f2b8533f86a08d570a43b939a96fd0d2b298f546a13b7252a1a5faf906363f33) |

**Deterministic Public Challenge Agent Signers (Zero Secrets in Git):**
- **Testnet:** `SHA-256("ORBITGUARD-V3-PUBLIC-CHALLENGE-TESTNET")` → `GBMKDKGCD2JPL3UDDSYKQ5ZRR7NVMPMCUNKNRFSSU5WWF6HOTLKWSBW2`
- **Mainnet:** `SHA-256("ORBITGUARD-V3-PUBLIC-CHALLENGE-MAINNET")` → `GA6VTVHIM3OJBEDXHUWYPEY7U4OK6UJKOKNVE4H5NSQIXAPY2D6F5X3J` (`max_per_payment = 0.00001 USDC`, `hourly = daily = 0.10 USDC`, allowlisted exclusively to our independent self-controlled loopback merchant)

**Deployed Protocol 30 Optimized WASM SHA-256 Hashes (Built with `stellar-cli 30.0.1`):**
- `orbitguard_account.wasm` (`18,956` bytes): `ac7ab562bdf3ee8b9fca84d214280b4c897de216c4fa8e7a677c05d147fc861e`
- `orbitguard_pq_owner.wasm` (`4,800` bytes): `38cd3e45d57ad2f0b9765297a79ac49bb1dd9a47b09155cc9648d5ea0f0d92fe`
- *Build reproducibility note:* On-chain WASMs were compiled on Windows (`rustc 1.100.1` + `stellar-cli 30.0.1`). GitHub Actions CI (`ubuntu-latest`) compiles the exact same source commit with `stellar contract build --optimize` and attests its Linux build artifact (`actions/attest-build-provenance`); OS toolchain metadata differences produce a distinct Linux SHA-256 while exporting identical contract code and specs.

---

## Why OrbitGuard V3 Exists

Autonomous AI agents paying for APIs via **HTTP 402 (`x402`)** face a fundamental custody dilemma:
1. Give an agent a normal Stellar `G...` Ed25519 key → one prompt injection or compromised tool call can drain 100% of the wallet via `SAC.transfer`, `SAC.approve`, or `SAC.burn`.
2. Wrap payments inside a custom escrow/proxy contract → breaks standard `@x402/stellar` facilitators (`x402.org`, OpenZeppelin Channels) that inspect strict SAC `transfer()` auth trees.

**OrbitGuard V3 solves both natively at the Soroban Protocol 30 `CustomAccountInterface::__check_auth` layer:**
- **Zero-Event Native x402 Compatibility:** Emits **0 contract events** inside `__check_auth`, keeping total simulation events `<= 1` and actual settled x402 fees at **`12,382` stroops (`0.0012382 XLM`)** on Testnet (`17,270` stroops simulated resource fee) and **`12,762` stroops** settled on Mainnet (`17,822` stroops simulated) — directly accepted by **Coinbase `x402.org`**, **OpenZeppelin Channels**, and **SDF's live Testnet `https://stellar.org/x402-demo/api/protected/testnet`** with zero custom facilitator or merchant changes.
- **Built-In Dual 1h + 24h Ring Sliding Window:** Fixed 400-byte persistent `DataKey::Window` (`25 × i128` hourly buckets enforcing coupled 2-slot 1h burst cap + 25-bucket 24h cap) defeats boundary-burst exploits with O(1) dust-DoS immunity.
- **CAP-84 Canonical Wildcard `MuxedAddress` Allowlist:** Normalizes `G...`, `C...`, `M...`, and Protocol 30 `W...` muxed addresses via `MuxedAddress::address()` inside `__check_auth`, so one merchant allowlist entry covers all dynamic invoice memo IDs.
- **Sole NIST FIPS-204 ML-DSA-65 Cold Owner:** `OrbitGuardPqOwner` (86 SLOC / 112 lines) uses Protocol 30 `ml_dsa_65_verify` with domain separation context `orbitguard.pq.v3` (`3.94M` CPU instructions = **0.99%** of the 400M Soroban CPU budget, `4.1 KB` TX = **3.1%** of the 132 KB limit). Zero Ed25519 owner backdoor; `transfer_owner` requires 2-party authorization from both old and new owners.

---

## 4 Verified Differences vs. OpenZeppelin `stellar-contracts` (`main`)

| Capability | OpenZeppelin `stellar-contracts` (`main`) | Stellar OrbitGuard V3 |
|---|---|---|
| **1. Canonical Wildcard Muxed Allowlist** | `recipient_guard` matches exact `MuxedAddress` (including muxed ID) per entry | Normalizes CAP-84 `G…`/`C…`/`M…`/`W…` via `MuxedAddress::address()` so one merchant rule covers all dynamic invoice IDs |
| **2. Built-In Dual 1h + 24h Ring Window** | `spending_limit` ships a 24+1 single-period bucket ring | Couples 2-slot 1h burst + 25-bucket 24h caps plus global & per-merchant `max_per_payment` in one 400-byte entry and lossless O(1) pause |
| **3. Zero-Event Native x402 `__check_auth`** | Modular policy hooks emit contract events on enforcement, conflicting with official x402 facilitator `events.length <= 1` checks | Zero contract events inside `__check_auth`; verified live on Coinbase `x402.org`, OpenZeppelin Channels, and `stellar.org/x402-demo` |
| **4. Sole FIPS-204 ML-DSA-65 Cold Owner** | Classic Ed25519 / Secp256r1 / WebAuthn signers | Dedicated 86-SLOC (112-line) Protocol 30 `ml_dsa_65_verify` cold owner contract (`orbitguard.pq.v3`) with zero Ed25519 admin fallback |

---

## Academic & Security Foundations

Our threat model and spending-window invariants directly implement countermeasures from peer-reviewed agent-security research:
1. **Prompt-to-Wallet Exfiltration & Privilege Escalation:** Strict function allowlist (`SAC.transfer` only; `approve`, `burn`, `transfer_from`, secondary tokens, and governance calls rejected at `__check_auth` / Soroban Host layer) — addressing indirect prompt injection tool hijacking (*Greshake et al.*, arXiv:2302.12173; *Zhan et al. InjecAgent*, arXiv:2403.02691).
2. **Bounded Autonomous Spending Under Compromised Hot Keys:** Formal separation between bounded hot-agent execution authority and offline post-quantum cold sovereignty (*NIST FIPS 204 ML-DSA-65*, 2024; coupled 1h/24h full-weight ring window defeating boundary-burst double-limit exploits).
3. **Exact-Error Real-Signature Rust Test Suite:** All **30 Rust tests** (25 `orbitguard-account` + 5 `orbitguard-pq-owner`: 26 real-signature Ed25519/ML-DSA-65 tests including true 1-bit ML-DSA signature flip tests `a17` & `test_pq_owner_rejects_1bit_corrupted_signature`, plus 3 pure window-model/256-case `proptest` tests and 1 permissionless `bump_ttl` test) assert exact error codes (`Error(Contract, #...)`, `Unauthorized function call`, `Error(Crypto, InvalidInput)`). Zero `mock_all_auths()` is ever used on OrbitGuard contract calls (used only for SAC test-token mint setup in test fixtures).

---

## Quickstart & Verification (< 60s, Zero Secrets)

```bash
# 1. Install dependencies & run offline unit tests (includes zero-secret S... repo scan)
npm ci
npm test

# 2. Verify live Testnet deployment (16/16 checks: 6 signed attacks + control + 7 on-chain receipts)
npm run judge

# 3. Verify live Mainnet $5 USDC Challenge vault (13/13 checks, zero fee, zero drain)
npm run judge:mainnet

# 4. Run all 30 Rust + ML-DSA-65 + proptest tests & Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# 5. Start unbound x402 MCP server (5 tools; compatible with Claude / Cursor / Codex)
npm run mcp
```

See [`skills/orbitguard/SKILL.md`](./skills/orbitguard/SKILL.md) for standard `agentskills.io` agent integration instructions.

---

## Honest Known Limits & Submission History

- **Unaudited Hackathon Software:** Both Soroban contracts have 30 Rust unit/adversarial/proptest suites and live Testnet/Mainnet verification, but have not undergone a third-party external security audit.
- **Browser ML-DSA-65 Test Payload:** The Arena's "Test Forged ML-DSA-65 Sig" button sends a forged/malformed 3,309-byte payload so no real cold-owner signature is ever exposed in-browser; true 1-bit flip tests against valid FIPS-204 signatures run in Rust (`attack.rs` `a17` and `orbitguard-pq-owner/src/test.rs`).
- **Authorized-Merchant Slow Drip:** Because the public challenge signer is intentionally exposed, anyone holding it could spend up to `0.10 USDC / 24h` **only** to our own allowlisted loopback merchant (`0.00001 USDC` per tx). They can never redirect a single stroop to any external address or exceed the sliding window; cold ML-DSA-65 `set_paused(true)` halts all agent spend in O(1).
- **Front-Running `withdraw()` Without Pause:** Before executing a full cold `withdraw()`, the cold owner should always call `set_paused(true)` first (as implemented and proved on-chain in our deployment script) so an active agent cannot race a 1-stroop spend.
- **Persistent TTL Renewal:** Standard Soroban state archival requires periodic `ExtendFootprintTTL` (or permissionless `bump_ttl`) for long-lived vaults; archived entries fail closed and never reset spending windows.
- **Commit History & V1 Archive Disclosure:** The repository's initial prototype commit was created on `2026-12-12` (archived on tag `v1-legacy-vault` at `2026-12-18`). All V3 Soroban contracts (`orbitguard-account`, `orbitguard-pq-owner`), WASMs, Rust test/attack suites, SDK client (`src/orbitguard-v3-client.mjs`), `demo/run-judge.mjs`, and the Light Slate-Paper Judge Arena UI (`docs/`) were written clean-room during the submission window; `mcp/server.mjs` was refactored from v1 to be contract-unbound and native x402 v2.

---

## Repository Structure

```text
contracts/
  orbitguard-account/   # Protocol 30 Smart Account (__check_auth + dual 1h/24h window + 25 Rust tests)
  orbitguard-pq-owner/  # 86-SLOC (112-line) sole NIST FIPS-204 ML-DSA-65 cold owner (+ 5 Rust tests)
src/
  config.mjs            # Network configs, 18 AccountError decoders, domain constants
  orbitguard-v3-client.mjs # @stellar/stellar-sdk@17.5 + @x402/* + @noble/post-quantum SDK
mcp/
  server.mjs            # Unbound stdio JSON-RPC 2.0 MCP server (5 tools)
skills/
  orbitguard/SKILL.md   # Standard agentskills.io skill definition
docs/
  index.html, arena.css, arena.js, deployments.json # Light Slate-Paper Judge Arena (GitHub Pages)
demo/
  run-judge.mjs         # One-command <60s zero-secret Testnet & Mainnet verifier (with backoff retry)
scripts/
  deploy-v3.mjs         # Persist-before-deploy + cold-recovery deployment script
test/
  v3-unit.test.mjs      # 8 deterministic Node unit tests + zero-secret repo scan
```

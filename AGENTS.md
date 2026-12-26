# Stellar OrbitGuard V3 — Agent Instructions

## Overview
Stellar OrbitGuard V3 is a clean-room Soroban Protocol 30 Smart Account (`contracts/orbitguard-account`) paired with a sole NIST FIPS-204 ML-DSA-65 cold owner (`contracts/orbitguard-pq-owner`).

## Key Paths
- `contracts/orbitguard-account/` — Zero-event `CustomAccountInterface::__check_auth` policy engine, 25-bucket full-weight sliding window (`src/window.rs`), 25 Rust tests + proptest (`src/test.rs`, `src/attack.rs`).
- `contracts/orbitguard-pq-owner/` — 86-SLOC (112-line) sole ML-DSA-65 cold owner using Protocol 30 `ml_dsa_65_verify` (`orbitguard.pq.v3` domain context) + 5 Rust tests.
- `src/orbitguard-v3-client.mjs` — `@stellar/stellar-sdk@17.5.0` + `@x402/stellar@2.35.0` + `@x402/fetch@2.35.0` + `@noble/post-quantum@0.8.1` client SDK.
- `mcp/server.mjs` — Unbound stdio MCP server exposing 5 read/simulate/x402-pay/verify tools.
- `skills/orbitguard/SKILL.md` — Standard `agentskills.io` agent skill file.
- `docs/` — Zero-wallet Light Slate-Paper `Break-the-Vault Judge Arena` (`index.html`, `arena.css`, `arena.js`, `deployments.json`).
- `demo/run-judge.mjs` — One-command `< 60s` zero-secret enforcing verification runner (`npm run judge`).

## Commands
- Rust workspace tests: `cargo test --workspace`
- Rust lint: `cargo clippy --workspace --all-targets -- -D warnings`
- Optimized Protocol 30 WASM build: `stellar contract build --optimize`
- Node unit tests (includes zero-secret `S[A-Z2-7]{55}` repo scan): `npm test`
- Live Testnet Judge suite: `npm run judge`
- Live Mainnet Judge suite: `npm run judge:mainnet`
- Start unbound MCP server: `npm run mcp`

## Guardrails
- Never commit any Stellar secret key (`S[A-Z2-7]{55}`) or ML-DSA-65 secret key to the repository.
- Never call `mock_all_auths()` on `orbitguard-account` or `orbitguard-pq-owner` invocations in tests (only used for test-token mint setup).
- Never emit `env.events()` inside `__check_auth` (breaks official x402 facilitator `events.length <= 1` rule).
- Never mutate `v1-legacy-vault` git tag (historical pre-window archive, excluded from V3 judging).

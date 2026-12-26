import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, "..");
export const DEFAULT_DEPLOYMENTS_PATH = path.join(REPO_ROOT, "docs", "deployments.json");

export const USDC_DECIMALS = 7;
export const USDC_SCALE = 10_000_000n;

export const PQ_DOMAIN_CONTEXT_STR = "orbitguard.pq.v3";
export const PQ_DOMAIN_CONTEXT = new TextEncoder().encode(PQ_DOMAIN_CONTEXT_STR);

export const PUBLIC_CHALLENGE_SEEDS = Object.freeze({
  testnet: "ORBITGUARD-V3-PUBLIC-CHALLENGE-TESTNET",
  mainnet: "ORBITGUARD-V3-PUBLIC-CHALLENGE-MAINNET",
});

export const DUMMY_SIMULATION_SOURCE =
  "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

// Exact AccountError enum from contracts/orbitguard-account/src/lib.rs (lines 28-47)
export const ACCOUNT_ERROR_CODES = Object.freeze({
  1: { name: "AlreadyInitialized", summary: "Contract already initialized." },
  2: { name: "InvalidLimits", summary: "Invalid spending limit hierarchy." },
  3: { name: "InvalidAmount", summary: "Transfer amount must be strictly positive (amount > 0)." },
  4: { name: "VaultPaused", summary: "Smart account is paused by owner (fail-closed)." },
  5: { name: "InvalidSignatureCount", summary: "__check_auth requires exactly 1 Ed25519 signature." },
  6: { name: "UnknownSigner", summary: "Signer public key does not match configured agent_pk." },
  7: { name: "InvalidContextCount", summary: "__check_auth allows strictly 1 auth context per entry." },
  8: { name: "DisallowedContext", summary: "Only Context::Contract invocations are permitted." },
  9: { name: "DisallowedToken", summary: "Target token contract does not match configured SAC token." },
  10: { name: "DisallowedFunction", summary: "__check_auth allows strictly SAC transfer(); approve/burn blocked." },
  11: { name: "InvalidTransferArgs", summary: "Invalid transfer argument count, sender, or types." },
  12: { name: "MerchantNotApproved", summary: "Canonical recipient address is not on the approved merchant allowlist." },
  13: { name: "ExceedsMaxPerPayment", summary: "Transfer amount exceeds configured global max_per_payment." },
  14: { name: "ExceedsMerchantCap", summary: "Transfer amount exceeds this merchant's max_per_payment cap." },
  15: { name: "ExceedsHourlyLimit", summary: "Transfer exceeds strict 1-hour sliding window cap." },
  16: { name: "ExceedsDailyLimit", summary: "Transfer exceeds strict 24-hour sliding window cap." },
  17: { name: "InvalidOwner", summary: "Owner address cannot be the Smart Account itself." },
  18: { name: "Overflow", summary: "Arithmetic overflow inside sliding window accounting." },
});

// Exact PqOwnerError enum from contracts/orbitguard-pq-owner/src/lib.rs (lines 24-26)
export const PQ_OWNER_ERROR_CODES = Object.freeze({
  1: { name: "NotInitialized", summary: "OrbitGuardPqOwner public key not initialized." },
});

export function normalizeNetworkName(network) {
  const raw = String(network || process.env.STELLAR_NETWORK || "testnet")
    .trim()
    .toLowerCase();
  if (raw === "mainnet" || raw === "pubnet" || raw === "public" || raw === "stellar:pubnet") {
    return "mainnet";
  }
  return "testnet";
}

export function getCaip2Network(network) {
  return normalizeNetworkName(network) === "mainnet" ? "stellar:pubnet" : "stellar:testnet";
}

export function loadDeployments(deploymentsPath = DEFAULT_DEPLOYMENTS_PATH) {
  const raw = fs.readFileSync(deploymentsPath, "utf8");
  return JSON.parse(raw);
}

export function getNetworkConfig(network = process.env.STELLAR_NETWORK || "testnet", overrides = {}) {
  const netKey = normalizeNetworkName(network);
  const deployments = loadDeployments(overrides.deploymentsPath || DEFAULT_DEPLOYMENTS_PATH);
  const base = deployments[netKey] || deployments.testnet || {};

  const rpcUrl =
    overrides.rpcUrl ||
    process.env.STELLAR_RPC_URL ||
    base.rpcUrl ||
    (netKey === "mainnet"
      ? "https://mainnet.sorobanrpc.com"
      : "https://soroban-testnet.stellar.org");

  const horizonUrl =
    overrides.horizonUrl ||
    process.env.STELLAR_HORIZON_URL ||
    base.horizonUrl ||
    (netKey === "mainnet"
      ? "https://horizon.stellar.org"
      : "https://horizon-testnet.stellar.org");

  const networkPassphrase =
    overrides.networkPassphrase ||
    process.env.STELLAR_NETWORK_PASSPHRASE ||
    base.networkPassphrase ||
    (netKey === "mainnet"
      ? "Public Global Stellar Network ; September 2015"
      : "Test SDF Network ; September 2015");

  const explorerBase =
    overrides.explorerBase ||
    base.explorerBase ||
    (netKey === "mainnet"
      ? "https://stellar.expert/explorer/public"
      : "https://stellar.expert/explorer/testnet");

  return {
    ...base,
    network: netKey,
    caip2: getCaip2Network(netKey),
    rpcUrl,
    horizonUrl,
    networkPassphrase,
    explorerBase,
    publicChallengeSeed:
      overrides.publicChallengeSeed ||
      base.publicChallengeSeed ||
      PUBLIC_CHALLENGE_SEEDS[netKey],
    accountId: overrides.accountId ?? process.env.ORBITGUARD_ACCOUNT_ID ?? base.accountId ?? "",
    pqOwnerId: overrides.pqOwnerId ?? process.env.ORBITGUARD_PQ_OWNER_ID ?? base.pqOwnerId ?? "",
    tokenId: overrides.tokenId ?? process.env.ORBITGUARD_TOKEN_ID ?? base.tokenId ?? "",
    tokenSymbol: overrides.tokenSymbol || base.tokenSymbol || "USDC",
    tokenDecimals: overrides.tokenDecimals ?? base.tokenDecimals ?? USDC_DECIMALS,
  };
}

export function decodeAccountError(errMsg = "") {
  const match = String(errMsg).match(/Error\(Contract,\s*#(\d+)\)/);
  if (!match) return null;
  const code = Number(match[1]);
  const info = ACCOUNT_ERROR_CODES[code];
  return {
    code,
    name: info ? info.name : `UnknownContractError(${code})`,
    summary: info ? info.summary : `Contract error code #${code}.`,
  };
}

export function formatTokenAmount(rawAmount, decimals = USDC_DECIMALS, symbol = "USDC") {
  if (rawAmount === null || rawAmount === undefined || rawAmount === "") return "—";
  const value = BigInt(rawAmount);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const frac = abs % scale;
  const fracPadded = frac.toString().padStart(decimals, "0");
  const fracTrimmed = fracPadded.replace(/0+$/, "");
  const decimalStr = fracTrimmed.length >= 2 ? fracTrimmed : fracPadded.slice(0, Math.min(2, decimals));
  const numberStr = `${negative ? "-" : ""}${whole.toString()}.${decimalStr}`;
  return symbol ? `${numberStr} ${symbol}` : numberStr;
}

export function normalizeScVal(value) {
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Uint8Array || Buffer.isBuffer(value)) {
    return Buffer.from(value).toString("hex");
  }
  if (Array.isArray(value)) return value.map(normalizeScVal);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = normalizeScVal(v);
    }
    return out;
  }
  return value;
}

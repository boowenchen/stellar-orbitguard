export const STROOPS_PER_XLM = 10_000_000n;

export const DEFAULT_CONFIG = {
  network: process.env.STELLAR_NETWORK || "testnet",
  rpcUrl:
    process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org",
  networkPassphrase:
    process.env.STELLAR_NETWORK_PASSPHRASE ||
    "Test SDF Network ; September 2015",
  // Populated with the verified Stellar Testnet (Protocol 30 "Bell") deployment
  contractId:
    process.env.ORBITGUARD_CONTRACT_ID ||
    "CCKAQQPY7HJR52IZOS2ZRRWGBSXCLT4HBIBWF5QHNNW2ZSBBK3JEHFW4",
  tokenId:
    process.env.ORBITGUARD_TOKEN_ID ||
    "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC", // Native XLM SAC on Testnet
  demoOwner:
    process.env.ORBITGUARD_DEMO_OWNER ||
    "GCEVYYVLL5I6WYSW2INOQCWZM64C6DMSKUQCJVAFUQBEWUSHATJPQVJ6",
  demoAgent:
    process.env.ORBITGUARD_DEMO_AGENT ||
    "GDLJEFL5AFRG2ZB5DJDE5M6AC7QLPFHVC5PMYAX34SLDRPICVMLXZGL3",
  demoMerchant:
    process.env.ORBITGUARD_DEMO_MERCHANT ||
    "GBQUM6AI2WOP6YAOREVYUQ5KQ7ZP5VXXNRPW2ECXA4HYSV6SLGP4NU4A",
  demoRogueMerchant:
    process.env.ORBITGUARD_DEMO_ROGUE ||
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
  verifiedTxHashes: {
    uploadWasm:
      "2f38447eb1bc32deddba7cdeb1f495b9b63671d74a8d9a8e3eed6c726794905b",
    deploy:
      "32af8764ab4481e22cbdc4c0de088ffe726258d62ee42e4e9b1b6f0ac91f71b0",
    init: "df100a8492b2fc8fe9f53306d6a5cb419612929a6ea10087c754d6edb1df9242",
    deposit:
      "797a1bc6adcd371239653317bf4c88521c216de8e9de9c8b698deff9be4b81f5",
    approveMerchant:
      "628546a3a6440f2c3991d7d78b6cc8ec33ffb8a354725a0d819c3b87b18fcaef",
    payX402:
      "09b1caddb30ab425e5b39ebabd6d44bae69307f870d9102bfa083a2f0a6c7d32",
    createEscrow:
      "9ec19d734320cc324a61da6d07413a2b80a9f8d600f606716e700a0ee0e32cd5",
    releaseEscrow:
      "77dde7609c7cc6d31e806da15584ca19c96ebedb0582e30cc57485af2c819704",
    payX402Receipt2:
      "e7b103e8b92c5bfa9071eee88a2c63dcbc3ee36c86bc177963324c1d901d7f99",
  },
};

export const GUARD_ERROR_CODES = {
  1: "AlreadyInitialized",
  2: "NotInitialized",
  3: "InvalidAmount",
  4: "InvalidLimits",
  5: "VaultPaused",
  6: "MerchantNotApproved",
  7: "ExceedsPerTxLimit",
  8: "ExceedsMerchantCap",
  9: "ExceedsDailyLimit",
  10: "DuplicateRequestId",
  11: "InsufficientVaultBalance",
  12: "EscrowNotFound",
  13: "EscrowNotOpen",
  14: "EscrowNotExpired",
  15: "InvalidExpiry",
};

export function decodeGuardError(errMsg = "") {
  const m = String(errMsg).match(/Error\(Contract,\s*#(\d+)\)/);
  if (!m) return null;
  const code = Number(m[1]);
  return {
    code,
    name: GUARD_ERROR_CODES[code] || `UnknownContractError(${code})`,
  };
}

export function formatXlm(stroops) {
  const v = BigInt(stroops);
  const whole = v / STROOPS_PER_XLM;
  const frac = (v < 0n ? -v : v) % STROOPS_PER_XLM;
  const fracStr = frac.toString().padStart(7, "0").replace(/0+$/, "");
  return fracStr ? `${whole}.${fracStr} XLM` : `${whole} XLM`;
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

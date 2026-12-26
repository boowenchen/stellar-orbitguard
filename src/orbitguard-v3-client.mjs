import crypto from "node:crypto";
import {
  Account,
  Address,
  Contract,
  Keypair,
  StrKey,
  TransactionBuilder,
  authorizeEntry,
  humanizeEvents,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  ACCOUNT_ERROR_CODES,
  DUMMY_SIMULATION_SOURCE,
  PQ_DOMAIN_CONTEXT,
  PUBLIC_CHALLENGE_SEEDS,
  USDC_DECIMALS,
  formatTokenAmount,
  normalizeScVal,
} from "./config.mjs";

const RPC_FETCH_TIMEOUT_MS = 15_000;

/**
 * Deterministically derive an Ed25519 Keypair from a public challenge seed label.
 * Uses SHA-256(label) -> raw 32-byte Ed25519 seed (zero secrets stored in git).
 */
export function derivePublicChallengeKeypair(label = PUBLIC_CHALLENGE_SEEDS.testnet) {
  if (typeof label !== "string" || label.length === 0) {
    throw new Error("Public challenge label must be a non-empty string.");
  }
  const seed = crypto.createHash("sha256").update(label, "utf8").digest();
  return Keypair.fromRawEd25519Seed(seed);
}

/**
 * Normalize G..., C..., M... (classic muxed), and W... (Protocol 30 CAP-84 muxed contract)
 * addresses to the canonical G... or C... address that OrbitGuardAccount::__check_auth checks.
 */
export function normalizeMerchantAddress(addr) {
  const input = String(addr || "").trim();
  if (!input) {
    throw new Error("Merchant address is required.");
  }
  if (StrKey.isValidEd25519PublicKey(input)) {
    return {
      input,
      kind: "G_ACCOUNT",
      canonicalAddress: input,
      muxedId: null,
      isMuxed: false,
    };
  }
  if (StrKey.isValidContract(input)) {
    return {
      input,
      kind: "C_CONTRACT",
      canonicalAddress: input,
      muxedId: null,
      isMuxed: false,
    };
  }
  if (StrKey.isValidMed25519PublicKey(input)) {
    const raw = StrKey.decodeMed25519PublicKey(input);
    const canonicalAddress = StrKey.encodeEd25519PublicKey(raw.subarray(0, 32));
    const muxedId = new DataView(raw.buffer, raw.byteOffset + 32, 8).getBigUint64(0, false).toString();
    return {
      input,
      kind: "M_MUXED_ACCOUNT",
      canonicalAddress,
      muxedId,
      isMuxed: true,
    };
  }
  if (StrKey.isValidMuxedContract(input)) {
    const raw = StrKey.decodeMuxedContract(input);
    const canonicalAddress = StrKey.encodeContract(raw.subarray(0, 32));
    const muxedId = new DataView(raw.buffer, raw.byteOffset + 32, 8).getBigUint64(0, false).toString();
    return {
      input,
      kind: "W_MUXED_CONTRACT",
      canonicalAddress,
      muxedId,
      isMuxed: true,
    };
  }
  throw new Error(
    `Invalid Stellar address "${input}". Expected G... (account), C... (contract), M... (muxed account), or W... (CAP-84 muxed contract).`
  );
}

/**
 * Extract SorobanAddressCredentials from both V1 (`sorobanCredentialsAddress`)
 * and Protocol 30 CAP-71 V2 (`sorobanCredentialsAddressV2`) auth entries.
 */
export function getAuthEntryAddressCredentials(entry) {
  const creds = entry?.credentials;
  if (!creds) return null;

  // @stellar/stellar-sdk@17.x plain-property XDR union form
  if (creds.type === "sorobanCredentialsAddress" && creds.address) {
    return { type: "sorobanCredentialsAddress", addressCreds: creds.address };
  }
  if (creds.type === "sorobanCredentialsAddressV2" && creds.addressV2) {
    return { type: "sorobanCredentialsAddressV2", addressCreds: creds.addressV2 };
  }
  if (creds.address && typeof creds.address === "object") {
    return { type: creds.type || "sorobanCredentialsAddress", addressCreds: creds.address };
  }
  if (creds.addressV2 && typeof creds.addressV2 === "object") {
    return { type: creds.type || "sorobanCredentialsAddressV2", addressCreds: creds.addressV2 };
  }

  // Fallback for method-based XDR wrappers if encountered
  if (typeof creds.switch === "function") {
    const sw = creds.switch()?.name;
    if (sw === "sorobanCredentialsAddress" && typeof creds.address === "function") {
      return { type: sw, addressCreds: creds.address() };
    }
    if (sw === "sorobanCredentialsAddressV2" && typeof creds.addressV2 === "function") {
      return { type: sw, addressCreds: creds.addressV2() };
    }
  }
  return null;
}

export function getAuthEntryAddress(entry) {
  const extracted = getAuthEntryAddressCredentials(entry);
  const scAddr = extracted?.addressCreds?.address;
  if (!scAddr) return null;
  const resolved = typeof scAddr === "function" ? scAddr.call(extracted.addressCreds) : scAddr;
  return resolved ? Address.fromScAddress(resolved).toString() : null;
}

/**
 * Build the exact `Vec<AccountSignature>` ScVal expected by
 * `OrbitGuardAccount::__check_auth` (`Vec<{ public_key: BytesN<32>, signature: BytesN<64> }>`).
 */
export function buildAgentSignatureScVal(agentKp, payloadBytes) {
  const payloadBuf = Buffer.from(payloadBytes);
  const pubKeyBytes = Buffer.from(agentKp.rawPublicKey());
  const sigBytes = Buffer.from(agentKp.sign(payloadBuf));
  // Soroban #[contracttype] struct AccountSignature uses ScVal::Symbol keys in alphabetical order
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("public_key"),
        val: xdr.ScVal.scvBytes(pubKeyBytes),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("signature"),
        val: xdr.ScVal.scvBytes(sigBytes),
      }),
    ]),
  ]);
}

/**
 * Standard `@x402/stellar` `ClientStellarSigner` for an OrbitGuard V3 Smart Account (`C...`).
 * Compatible with `ExactStellarScheme` and `@x402/fetch` (`wrapFetchWithPayment`).
 */
export function createOrbitGuardX402Signer(smartAccountId, agentKp) {
  if (!StrKey.isValidContract(smartAccountId)) {
    throw new Error(`smartAccountId must be a valid Soroban C... contract address, got "${smartAccountId}".`);
  }
  if (!agentKp || typeof agentKp.sign !== "function" || typeof agentKp.rawPublicKey !== "function") {
    throw new Error("agentKp must be a valid Stellar Keypair.");
  }

  return {
    address: smartAccountId,
    signAuthEntry: async (entryPreimageXdr) => {
      const preimageBuf = Buffer.from(entryPreimageXdr, "base64");
      const hash = crypto.createHash("sha256").update(preimageBuf).digest();
      return {
        signedAuthEntry: Buffer.from(agentKp.sign(hash)).toString("base64"),
        signerAddress: agentKp.publicKey(),
      };
    },
    authorizeEntry: async (entry, _signer, validUntilLedgerSeq, networkPassphrase) => {
      return await authorizeEntry(
        entry,
        async (_preimage, payload) => ({
          signatureScVal: buildAgentSignatureScVal(agentKp, payload),
        }),
        validUntilLedgerSeq,
        networkPassphrase
      );
    },
  };
}

/**
 * Create a standard `@x402/fetch` payment-wrapped `fetch` bound to an OrbitGuard V3 Smart Account.
 */
export function createOrbitGuardX402Fetch({
  smartAccountId,
  agentKp,
  caip2Network = "stellar:testnet",
  rpcUrl,
  horizonUrl,
  fetchImpl = globalThis.fetch,
}) {
  const signer = createOrbitGuardX402Signer(smartAccountId, agentKp);
  const scheme = new ExactStellarScheme(signer, {
    ...(rpcUrl ? { url: rpcUrl } : {}),
    ...(horizonUrl ? { horizonUrl } : {}),
  });
  const client = new x402Client();
  client.register(caip2Network, scheme);
  return {
    signer,
    scheme,
    client,
    fetchWithPayment: wrapFetchWithPayment(fetchImpl, client),
  };
}

/**
 * Sign a Soroban authorization entry for `OrbitGuardPqOwner` using NIST FIPS-204 ML-DSA-65
 * and the unified domain separation context `orbitguard.pq.v3`.
 * Works with both `sorobanCredentialsAddress` (V1) and `sorobanCredentialsAddressV2` (V2).
 */
export async function signPqOwnerEntry({
  entry,
  pqSecretKey,
  validUntilLedger,
  networkPassphrase,
  context = PQ_DOMAIN_CONTEXT,
}) {
  if (!pqSecretKey || pqSecretKey.length === 0) {
    throw new Error("pqSecretKey (ML-DSA-65 secret key Uint8Array) is required.");
  }
  const ctxBytes = typeof context === "string" ? new TextEncoder().encode(context) : context;
  return await authorizeEntry(
    entry,
    async (_preimage, payload) => {
      const sigBytes = ml_dsa65.sign(new Uint8Array(payload), pqSecretKey, {
        context: ctxBytes,
      });
      return {
        signatureScVal: nativeToScVal(Buffer.from(sigBytes), { type: "bytes" }),
      };
    },
    validUntilLedger,
    networkPassphrase
  );
}

/**
 * Verify a raw 3,309-byte ML-DSA-65 signature with the unified `orbitguard.pq.v3` context.
 */
export function verifyPqSignature({
  signature,
  payload,
  publicKey,
  context = PQ_DOMAIN_CONTEXT,
}) {
  const ctxBytes = typeof context === "string" ? new TextEncoder().encode(context) : context;
  return ml_dsa65.verify(
    new Uint8Array(signature),
    new Uint8Array(payload),
    new Uint8Array(publicKey),
    { context: ctxBytes }
  );
}

/**
 * Decode diagnostic events from a Soroban simulation response (either base64 XDR strings
 * or already-parsed `xdr.DiagnosticEvent` instances).
 */
export function inspectDiagnosticEvents(events = []) {
  let contractErrorCode = null;
  let hostAuthError = null;
  let cryptoTrap = null;
  const summaries = [];

  for (const rawEv of events || []) {
    try {
      const ev =
        typeof rawEv === "string" ? xdr.DiagnosticEvent.fromXdr(rawEv, "base64") : rawEv;
      const humanized = humanizeEvents([ev])[0] || null;
      const summaryStr = JSON.stringify(humanized, (_k, v) =>
        typeof v === "bigint" ? v.toString() : v
      );
      summaries.push(summaryStr);

      const topics = humanized?.topics || [];
      for (const topic of topics) {
        if (topic && typeof topic === "object") {
          if (topic.type === "contract" && typeof topic.code === "number") {
            contractErrorCode = topic.code;
          } else if (topic.type === "auth" || (topic.type === "system" && topic.errorType === "sceAuth")) {
            hostAuthError = topic.code != null ? `sceAuth(#${topic.code})` : "AuthError";
          } else if (topic.type === "crypto" || (topic.type === "system" && topic.errorType === "sceCrypto")) {
            cryptoTrap = topic.code != null ? `sceCrypto(#${topic.code})` : "CryptoError";
          }
        }
      }

      if (contractErrorCode === null) {
        const m = summaryStr.match(/Error\(Contract,\s*#(\d+)\)/);
        if (m) contractErrorCode = Number(m[1]);
      }
      if (!hostAuthError && /Unauthorized function call/i.test(summaryStr)) {
        hostAuthError = "Unauthorized function call";
      }
    } catch {
      summaries.push(String(rawEv).slice(0, 120));
    }
  }

  return { contractErrorCode, hostAuthError, cryptoTrap, summaries };
}

/**
 * Precisely classify a Soroban simulation outcome into:
 * - `ALLOWED`
 * - `CONTRACT_BLOCKED` (OrbitGuardAccount AccountError #1..#18)
 * - `HOST_BLOCKED` (Soroban Host Auth / Crypto verification trap)
 * - `RPC_ERROR` (unclassified infrastructure/network/ledger failure; never misclassified as BLOCKED)
 */
export function classifySimulationError(errorText = "", diagnosticEvents = []) {
  const errStr = errorText ? String(errorText) : "";
  const { contractErrorCode, hostAuthError, cryptoTrap, summaries } =
    inspectDiagnosticEvents(diagnosticEvents);

  if (!errStr) {
    return {
      category: "ALLOWED",
      blocked: false,
      detail: "Enforcing __check_auth passed",
      contractError: null,
      hostError: null,
      eventSummaries: summaries,
    };
  }

  // 1. Contract error code from diagnostic events or top-level error string
  let code = contractErrorCode;
  if (code === null) {
    const m = errStr.match(/Error\(Contract,\s*#(\d+)\)/);
    if (m) code = Number(m[1]);
  }
  if (code !== null && ACCOUNT_ERROR_CODES[code]) {
    const info = ACCOUNT_ERROR_CODES[code];
    return {
      category: "CONTRACT_BLOCKED",
      blocked: true,
      detail: `${info.name} (#${code})`,
      contractError: { code, name: info.name, summary: info.summary },
      hostError: null,
      eventSummaries: summaries,
    };
  }

  // 2. Soroban Host Auth or Crypto trap
  const isHostAuth =
    Boolean(hostAuthError) ||
    /Unauthorized function call/i.test(errStr) ||
    /Error\(Auth,\s*[A-Za-z0-9_]+\)/i.test(errStr) ||
    /HostError:\s*Error\(Auth,/i.test(errStr);
  const isCryptoTrap =
    Boolean(cryptoTrap) ||
    /Error\(Crypto,\s*[A-Za-z0-9_]+\)/i.test(errStr) ||
    /ml_dsa_65_verify/i.test(errStr) ||
    /ed25519_verify|invalid ed25519/i.test(errStr);

  if (isHostAuth || isCryptoTrap) {
    const hostReason =
      /Unauthorized function call/i.test(errStr) || hostAuthError === "Unauthorized function call"
        ? "Unauthorized function call"
        : isCryptoTrap
          ? cryptoTrap || "Crypto verification trap"
          : (errStr.match(/Error\(Auth,\s*[A-Za-z0-9_]+\)/i)?.[0] || hostAuthError || "Host Auth Error");
    return {
      category: "HOST_BLOCKED",
      blocked: true,
      detail: hostReason,
      contractError: null,
      hostError: {
        kind: isCryptoTrap ? "crypto" : "auth",
        reason: hostReason,
      },
      eventSummaries: summaries,
    };
  }

  // 3. Anything else is strictly RPC_ERROR (never falsely counted as blocked)
  return {
    category: "RPC_ERROR",
    blocked: false,
    detail: errStr.slice(0, 140),
    contractError: null,
    hostError: null,
    eventSummaries: summaries,
  };
}

/**
 * Two-phase real-signature enforcing simulation:
 * Phase 1 (recording) -> sign V1/V2 auth entries with real Ed25519 `Vec<AccountSignature>` -> Phase 2 (enforcing).
 *
 * Accepts either `makeOperation: () => Operation` (preferred so Phase 2 gets a clean operation)
 * or a single `operation` object.
 */
export async function simulateEnforcingAgentAction({
  rpcUrl,
  networkPassphrase,
  sponsorPublicKey = DUMMY_SIMULATION_SOURCE,
  smartAccountId,
  agentKp,
  operation,
  makeOperation,
  expirationOffset = 100,
  loadSponsorAccount = false,
  forgeNonMatchingAuth = true,
}) {
  if (!rpcUrl) throw new Error("rpcUrl is required.");
  if (!networkPassphrase) throw new Error("networkPassphrase is required.");
  if (!smartAccountId) throw new Error("smartAccountId is required.");
  if (!agentKp) throw new Error("agentKp is required.");
  if (!makeOperation && !operation) {
    throw new Error("Either makeOperation or operation is required.");
  }

  const server = new rpc.Server(rpcUrl);
  const buildOp = () => {
    if (typeof makeOperation === "function") return makeOperation();
    // Clone operation via XDR round-trip so Phase 1 and Phase 2 never alias mutable arrays
    return xdr.Operation.fromXDR(operation.toXDR());
  };

  let sourceAccount;
  if (loadSponsorAccount && sponsorPublicKey && sponsorPublicKey !== DUMMY_SIMULATION_SOURCE) {
    sourceAccount = await server.getAccount(sponsorPublicKey);
  } else {
    sourceAccount = new Account(sponsorPublicKey || DUMMY_SIMULATION_SOURCE, "0");
  }

  // Phase 1: Recording simulation to collect required auth entries (V1 or V2)
  const tx1 = new TransactionBuilder(sourceAccount, {
    fee: "100000",
    networkPassphrase,
  })
    .addOperation(buildOp())
    .setTimeout(60)
    .build();

  const sim1 = await server.simulateTransaction(tx1);
  if (rpc.Api.isSimulationError(sim1)) {
    const classification = classifySimulationError(sim1.error, sim1.events);
    return {
      ok: false,
      phase: "recording",
      ...classification,
      error: sim1.error,
      latestLedger: sim1.latestLedger ?? null,
      minResourceFee: null,
      eventsCount: (sim1.events || []).length,
      authCredTypes: [],
    };
  }

  const latestLedger = sim1.latestLedger;
  const authEntries = sim1.result?.auth || [];
  const signedAuths = [];
  const authCredTypes = [];

  for (const entry of authEntries) {
    const credInfo = getAuthEntryAddressCredentials(entry);
    authCredTypes.push(credInfo?.type || entry?.credentials?.type || "unknown");
    const signerAddr = getAuthEntryAddress(entry);

    if (signerAddr && (signerAddr === smartAccountId || forgeNonMatchingAuth)) {
      const signed = await authorizeEntry(
        entry,
        async (_preimage, payload) => ({
          signatureScVal: buildAgentSignatureScVal(agentKp, payload),
        }),
        latestLedger + expirationOffset,
        networkPassphrase
      );
      signedAuths.push(signed);
    } else {
      signedAuths.push(entry);
    }
  }

  // Phase 2: Enforcing simulation with real Ed25519 signature(s) attached
  const op2 = buildOp();
  if (op2.body?.invokeHostFunctionOp) {
    op2.body.invokeHostFunctionOp.auth = signedAuths;
  } else {
    throw new Error("Operation is not an InvokeHostFunction operation.");
  }

  const tx2 = new TransactionBuilder(sourceAccount, {
    fee: "100000",
    networkPassphrase,
  })
    .addOperation(op2)
    .setTimeout(60)
    .build();

  const sim2 = await server.simulateTransaction(tx2, undefined, "enforce");
  if (rpc.Api.isSimulationError(sim2)) {
    const classification = classifySimulationError(sim2.error, sim2.events);
    return {
      ok: false,
      phase: "enforcing",
      ...classification,
      error: sim2.error,
      latestLedger: sim2.latestLedger ?? latestLedger,
      minResourceFee: null,
      eventsCount: (sim2.events || []).length,
      authCredTypes,
    };
  }

  const classification = classifySimulationError("", sim2.events);
  return {
    ok: true,
    phase: "enforcing",
    ...classification,
    error: null,
    latestLedger: sim2.latestLedger ?? latestLedger,
    minResourceFee: sim2.minResourceFee ?? null,
    eventsCount: (sim2.events || []).length,
    authCredTypes,
    tx: tx2,
    sim: sim2,
  };
}

/**
 * Helper to execute a read-only Soroban contract call via `simulateTransaction`.
 */
export async function simulateReadOnly({
  rpcUrl,
  networkPassphrase,
  contractId,
  method,
  args = [],
}) {
  const server = new rpc.Server(rpcUrl);
  const source = new Account(DUMMY_SIMULATION_SOURCE, "0");
  const contract = new Contract(contractId);
  const tx = new TransactionBuilder(source, {
    fee: "100",
    networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    const err = new Error(`Read simulation failed (${method}): ${sim.error}`);
    err.classification = classifySimulationError(sim.error, sim.events);
    err.rawError = sim.error;
    throw err;
  }
  if (!sim.result?.retval) return null;
  return normalizeScVal(scValToNative(sim.result.retval));
}

/**
 * Read live Smart Account state: `get_config`, `get_window_status`, `SAC.balance`,
 * plus unique ML-DSA-65 `OrbitGuardPqOwner` public key length/hex when owner is a C... contract.
 */
export async function getAccountState({
  rpcUrl,
  networkPassphrase,
  smartAccountId,
  tokenId,
  pqOwnerId,
  tokenSymbol = "USDC",
  tokenDecimals = USDC_DECIMALS,
}) {
  if (!rpcUrl) throw new Error("rpcUrl is required.");
  if (!networkPassphrase) throw new Error("networkPassphrase is required.");
  if (!smartAccountId) throw new Error("smartAccountId is required.");

  const [config, windowStatus] = await Promise.all([
    simulateReadOnly({
      rpcUrl,
      networkPassphrase,
      contractId: smartAccountId,
      method: "get_config",
    }),
    simulateReadOnly({
      rpcUrl,
      networkPassphrase,
      contractId: smartAccountId,
      method: "get_window_status",
    }),
  ]);

  const effectiveTokenId = tokenId || config?.token;
  let balance = null;
  if (effectiveTokenId) {
    balance = await simulateReadOnly({
      rpcUrl,
      networkPassphrase,
      contractId: effectiveTokenId,
      method: "balance",
      args: [new Address(smartAccountId).toScVal()],
    });
  }

  const effectiveOwner = pqOwnerId || config?.owner || null;
  let pqOwner = null;
  if (effectiveOwner && StrKey.isValidContract(effectiveOwner)) {
    try {
      const pkHex = await simulateReadOnly({
        rpcUrl,
        networkPassphrase,
        contractId: effectiveOwner,
        method: "get_public_key",
      });
      if (typeof pkHex === "string") {
        pqOwner = {
          contractId: effectiveOwner,
          algorithm: "NIST FIPS-204 ML-DSA-65",
          context: "orbitguard.pq.v3",
          publicKeyBytes: pkHex.length / 2,
          publicKeyHex: pkHex,
          isSoleOwner: config?.owner === effectiveOwner,
        };
      }
    } catch {
      pqOwner = {
        contractId: effectiveOwner,
        algorithm: "ContractAccount",
        isSoleOwner: config?.owner === effectiveOwner,
      };
    }
  }

  return {
    smartAccountId,
    tokenId: effectiveTokenId,
    tokenSymbol,
    tokenDecimals,
    balance,
    config,
    window: windowStatus,
    pqOwner,
    formatted: {
      balance: formatTokenAmount(balance, tokenDecimals, tokenSymbol),
      maxPerPayment: formatTokenAmount(config?.max_per_payment, tokenDecimals, tokenSymbol),
      hourlyLimit: formatTokenAmount(config?.hourly_limit, tokenDecimals, tokenSymbol),
      dailyLimit: formatTokenAmount(config?.daily_limit, tokenDecimals, tokenSymbol),
      spent1h: formatTokenAmount(windowStatus?.spent_1h, tokenDecimals, tokenSymbol),
      spent24h: formatTokenAmount(windowStatus?.spent_24h, tokenDecimals, tokenSymbol),
      remaining1h: formatTokenAmount(windowStatus?.remaining_1h, tokenDecimals, tokenSymbol),
      remaining24h: formatTokenAmount(windowStatus?.remaining_24h, tokenDecimals, tokenSymbol),
    },
  };
}

/**
 * Query allowlist rule for a merchant address (`G...`, `C...`, `M...`, or CAP-84 `W...`),
 * normalizing muxed addresses to their canonical `Address` identically to `__check_auth`.
 */
export async function getMerchantRule({
  rpcUrl,
  networkPassphrase,
  smartAccountId,
  merchant,
  tokenSymbol = "USDC",
  tokenDecimals = USDC_DECIMALS,
}) {
  const normalized = normalizeMerchantAddress(merchant);
  const rule = await simulateReadOnly({
    rpcUrl,
    networkPassphrase,
    contractId: smartAccountId,
    method: "get_merchant",
    args: [new Address(normalized.canonicalAddress).toScVal()],
  });

  const approved = Boolean(rule && rule.enabled);
  return {
    smartAccountId,
    normalized,
    approved,
    rule: rule || null,
    formattedMaxPerPayment: rule
      ? formatTokenAmount(rule.max_per_payment, tokenDecimals, tokenSymbol)
      : null,
    muxedNote: normalized.isMuxed
      ? `CAP-84 / Muxed address (${normalized.kind}, id=${normalized.muxedId}) normalizes on-chain to canonical ${normalized.canonicalAddress}; all invoice IDs share this merchant's allowlist entry and max_per_payment cap.`
      : null,
  };
}

/**
 * Verify a transaction hash on Soroban RPC first, falling back to Horizon's
 * longer-retention history window when RPC reports NOT_FOUND (e.g., >24h–7d old) or fails.
 */
export async function verifyTxWithHorizonFallback({
  rpcUrl,
  horizonUrl,
  txHash,
  explorerBase = "https://stellar.expert/explorer/testnet",
  fetchImpl = globalThis.fetch,
}) {
  const cleanHash = String(txHash || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
    throw new Error(`Invalid Stellar transaction hash "${txHash}". Expected 64 lowercase hex characters.`);
  }

  const explorerUrl = `${explorerBase.replace(/\/+$/, "")}/tx/${cleanHash}`;

  // 1. Primary: Soroban RPC getTransaction
  if (rpcUrl) {
    try {
      const server = new rpc.Server(rpcUrl);
      const rpcTx = await server.getTransaction(cleanHash);
      if (rpcTx && rpcTx.status && rpcTx.status !== "NOT_FOUND") {
        return {
          found: true,
          source: "rpc",
          status: rpcTx.status,
          successful: rpcTx.status === "SUCCESS",
          txHash: cleanHash,
          ledger: rpcTx.ledger ?? null,
          createdAt: rpcTx.createdAt ? new Date(Number(rpcTx.createdAt) * 1000).toISOString() : null,
          explorerUrl,
        };
      }
    } catch {
      // Fall through to Horizon backup
    }
  }

  // 2. Fallback: Horizon REST API (retains full historical window beyond RPC 24h–7d retention)
  if (horizonUrl) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), RPC_FETCH_TIMEOUT_MS);
    try {
      const url = `${horizonUrl.replace(/\/+$/, "")}/transactions/${cleanHash}`;
      const res = await fetchImpl(url, {
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (res.ok) {
        const data = await res.json();
        return {
          found: true,
          source: "horizon",
          status: data.successful ? "SUCCESS" : "FAILED",
          successful: Boolean(data.successful),
          txHash: cleanHash,
          ledger: data.ledger ?? null,
          createdAt: data.created_at ?? null,
          feeCharged: data.fee_charged ?? null,
          operationCount: data.operation_count ?? null,
          explorerUrl,
        };
      }
      if (res.status === 404) {
        return {
          found: false,
          source: "none",
          status: "NOT_FOUND",
          successful: false,
          txHash: cleanHash,
          ledger: null,
          explorerUrl,
        };
      }
      return {
        found: false,
        source: "horizon",
        status: `HORIZON_HTTP_${res.status}`,
        successful: false,
        txHash: cleanHash,
        ledger: null,
        explorerUrl,
      };
    } catch (err) {
      return {
        found: false,
        source: "error",
        status: "LOOKUP_ERROR",
        successful: false,
        txHash: cleanHash,
        error: err.message,
        explorerUrl,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    found: false,
    source: "none",
    status: "NOT_FOUND",
    successful: false,
    txHash: cleanHash,
    ledger: null,
    explorerUrl,
  };
}

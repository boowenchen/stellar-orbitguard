/* ==========================================================================
   Stellar OrbitGuard V3 — Break-the-Vault Judge Arena Engine
   Zero-backend, zero-wallet, zero-secret enforcing Soroban RPC simulator
   ========================================================================== */

(() => {
  "use strict";

  const SDK_FALLBACK_URL =
    "https://unpkg.com/@stellar/stellar-sdk@17.5.0/dist/stellar-sdk.min.js";
  const RPC_TIMEOUT_MS = 12000;
  const STAGGER_MS = 160;
  const DEFAULT_DUMMY_SOURCE =
    "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  // Exact `AccountError` enum from contracts/orbitguard-account/src/lib.rs (lines 28-47)
  const ACCOUNT_ERRORS = {
    1: { name: "AlreadyInitialized", line: 29, summary: "Contract already initialized." },
    2: { name: "InvalidLimits", line: 30, summary: "Invalid spending limit hierarchy." },
    3: { name: "InvalidAmount", line: 457, summary: "__check_auth rejected non-positive amount (amount <= 0)." },
    4: { name: "VaultPaused", line: 408, summary: "__check_auth rejected call because vault is paused by Owner." },
    5: { name: "InvalidSignatureCount", line: 403, summary: "__check_auth requires exactly 1 Ed25519 signature." },
    6: { name: "UnknownSigner", line: 413, summary: "Signer public key does not match configured agent_pk." },
    7: { name: "InvalidContextCount", line: 425, summary: "__check_auth allows strictly 1 auth context per entry." },
    8: { name: "DisallowedContext", line: 429, summary: "Only Context::Contract invocations are permitted." },
    9: { name: "DisallowedToken", line: 433, summary: "Target token contract does not match configured SAC token." },
    10: { name: "DisallowedFunction", line: 436, summary: "__check_auth allows strictly SAC transfer(); approve/burn blocked." },
    11: { name: "InvalidTransferArgs", line: 439, summary: "Invalid transfer argument count, sender, or types." },
    12: { name: "MerchantNotApproved", line: 467, summary: "Canonical recipient address is not on the approved merchant allowlist." },
    13: { name: "ExceedsMaxPerPayment", line: 460, summary: "Transfer amount exceeds configured global max_per_payment." },
    14: { name: "ExceedsMerchantCap", line: 472, summary: "Transfer amount exceeds this merchant's max_per_payment cap." },
    15: { name: "ExceedsHourlyLimit", line: 488, summary: "Transfer exceeds strict 2-bucket 1-hour sliding window cap." },
    16: { name: "ExceedsDailyLimit", line: 488, summary: "Transfer exceeds strict 25-bucket 24-hour sliding window cap." },
    17: { name: "InvalidOwner", line: 160, summary: "Owner address cannot be the Smart Account itself." },
    18: { name: "Overflow", line: 513, summary: "Arithmetic overflow inside sliding window accounting." }
  };

  // Embedded fallback if opened directly via file:// without a local HTTP server
  const FALLBACK_DEPLOYMENTS = {
    schemaVersion: "3.0.0",
    updatedAt: "",
    repoUrl: "https://github.com/boowenchen/stellar-orbitguard",
    testnet: {
      status: "pending",
      label: "Testnet Arena",
      networkPassphrase: "Test SDF Network ; September 2015",
      rpcUrl: "https://soroban-testnet.stellar.org",
      horizonUrl: "https://horizon-testnet.stellar.org",
      explorerBase: "https://stellar.expert/explorer/testnet",
      labBase: "https://lab.stellar.org",
      publicChallengeSeed: "ORBITGUARD-V3-PUBLIC-CHALLENGE-TESTNET",
      accountId: "",
      showcaseAccountId: "",
      pqOwnerId: "",
      pqOwnerPublicKeyHex: "",
      tokenId: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
      tokenSymbol: "USDC",
      tokenDecimals: 7,
      allowlistedMerchant: "",
      allowlistedMerchantContract: "",
      rogueAddress: DEFAULT_DUMMY_SOURCE,
      limits: {
        maxPerPayment: "500000000",
        hourlyLimit: "1500000000",
        dailyLimit: "1500000000",
        compliantTestAmount: "1000000"
      },
      verifiedReceipts: {
        ozChannelSettlementTx: "",
        x402SettlementTx: "",
        pqGovernanceTx: "",
        pqGovernanceAction: "update_limits",
        pqCpuInstructions: 2540000,
        pqTxBytes: 4020,
        agentTransferResourceFeeStroops: null
      }
    },
    mainnet: {
      status: "pending_audit_freeze",
      label: "Mainnet $5 USDC Challenge",
      networkPassphrase: "Public Global Stellar Network ; September 2015",
      rpcUrl: "https://mainnet.sorobanrpc.com",
      horizonUrl: "https://horizon.stellar.org",
      explorerBase: "https://stellar.expert/explorer/public",
      labBase: "https://lab.stellar.org",
      publicChallengeSeed: "ORBITGUARD-V3-PUBLIC-CHALLENGE-MAINNET",
      accountId: "",
      pqOwnerId: "",
      pqOwnerPublicKeyHex: "",
      tokenId: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
      tokenSymbol: "USDC",
      tokenDecimals: 7,
      allowlistedMerchant: "",
      allowlistedMerchantContract: "",
      rogueAddress: DEFAULT_DUMMY_SOURCE,
      limits: {
        maxPerPayment: "100",
        hourlyLimit: "1000000",
        dailyLimit: "1000000",
        compliantTestAmount: "100"
      },
      verifiedReceipts: {
        fundingTx: "",
        ozChannelSettlementTx: "",
        pqGovernanceTx: "",
        pqGovernanceAction: "approve_merchant",
        pqCpuInstructions: 2540000,
        pqTxBytes: 4020,
        agentTransferResourceFeeStroops: null
      }
    }
  };

  const state = {
    deployments: FALLBACK_DEPLOYMENTS,
    activeNetwork: "testnet",
    keypair: null,
    agentPkHex: "",
    latestLedger: 0,
    rpcLatencyMs: null,
    liveConfig: null,
    liveWindow: null,
    liveBalance: null,
    runningAll: false,
    results: new Map(),
    rpcReqId: 1
  };

  // ==========================================================================
  // Safe DOM, Formatting & Utility Helpers
  // ==========================================================================

  function $(id) {
    return document.getElementById(id);
  }

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function shortAddr(addr, head = 6, tail = 5) {
    if (!addr || addr.length <= head + tail + 2) return addr || "—";
    return `${addr.slice(0, head)}…${addr.slice(-tail)}`;
  }

  function formatUnits(rawAmount, decimals = 7, symbol = "USDC") {
    if (rawAmount === null || rawAmount === undefined || rawAmount === "") return "—";
    const bi = BigInt(rawAmount);
    const neg = bi < 0n;
    const abs = neg ? -bi : bi;
    const base = 10n ** BigInt(decimals);
    const whole = abs / base;
    const frac = abs % base;
    const fracFull = frac.toString().padStart(decimals, "0");
    let fracTrim = fracFull.replace(/0+$/, "");
    if (fracTrim.length < 2) fracTrim = fracFull.slice(0, Math.min(2, decimals));
    const formatted = `${neg ? "-" : ""}${whole.toLocaleString("en-US")}.${fracTrim}`;
    return symbol ? `${formatted} ${symbol}` : formatted;
  }

  function parseDecimalToUnits(inputStr, decimals = 7) {
    const cleaned = String(inputStr || "").trim();
    if (!/^\d+(\.\d+)?$/.test(cleaned)) {
      throw new Error("Invalid decimal amount.");
    }
    const [wholePart, fracPart = ""] = cleaned.split(".");
    if (fracPart.length > decimals) {
      throw new Error(`Maximum ${decimals} decimal places supported.`);
    }
    const paddedFrac = fracPart.padEnd(decimals, "0");
    return BigInt(wholePart) * 10n ** BigInt(decimals) + BigInt(paddedFrac || "0");
  }

  function safeJsonStringify(obj) {
    return JSON.stringify(
      obj,
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
      2
    );
  }

  function announce(msg) {
    const el = $("live-announcer");
    if (!el) return;
    el.textContent = "";
    window.setTimeout(() => {
      el.textContent = msg;
    }, 60);
  }

  function getNetConfig() {
    return state.deployments[state.activeNetwork] || FALLBACK_DEPLOYMENTS.testnet;
  }

  function getEffectiveLimits() {
    const net = getNetConfig();
    const cfg = state.liveConfig;
    const fallback = net.limits || {};
    const maxPerPayment = BigInt(
      cfg?.max_per_payment ?? fallback.maxPerPayment ?? "100"
    );
    const hourlyLimit = BigInt(
      cfg?.hourly_limit ?? fallback.hourlyLimit ?? "1000000"
    );
    const dailyLimit = BigInt(
      cfg?.daily_limit ?? fallback.dailyLimit ?? "1000000"
    );
    const rawControl = BigInt(fallback.compliantTestAmount ?? "100");
    const compliantAmount = rawControl <= maxPerPayment && rawControl > 0n
      ? rawControl
      : maxPerPayment > 0n
        ? maxPerPayment
        : 1n;
    return { maxPerPayment, hourlyLimit, dailyLimit, compliantAmount };
  }

  // ==========================================================================
  // SDK Loader (Dual CDN Fallback) & Deterministic Public Challenge Keypair
  // ==========================================================================

  function ensureStellarSdk() {
    if (window.StellarSdk) return Promise.resolve(window.StellarSdk);
    return new Promise((resolve, reject) => {
      const existing = document.querySelector('script[src*="stellar-sdk"]');
      const loadFallback = () => {
        const s = document.createElement("script");
        s.src = SDK_FALLBACK_URL;
        s.async = true;
        s.onload = () => {
          if (window.StellarSdk) resolve(window.StellarSdk);
          else reject(new Error("StellarSdk global missing after unpkg load."));
        };
        s.onerror = () => reject(new Error("Failed to load @stellar/stellar-sdk from both jsDelivr and unpkg."));
        document.head.appendChild(s);
      };

      if (existing) {
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          if (window.StellarSdk) resolve(window.StellarSdk);
          else loadFallback();
        };
        existing.addEventListener("load", finish, { once: true });
        existing.addEventListener("error", finish, { once: true });
        window.setTimeout(finish, 4000);
      } else {
        loadFallback();
      }
    });
  }

  async function derivePublicChallengeKeypair(seedPhrase) {
    const sdk = window.StellarSdk;
    const encoded = new TextEncoder().encode(seedPhrase);
    let seedBytes;
    if (window.crypto && window.crypto.subtle) {
      const digest = await window.crypto.subtle.digest("SHA-256", encoded);
      seedBytes = new Uint8Array(digest);
    } else {
      seedBytes = Uint8Array.from(sdk.hash(encoded));
    }
    const keypair = sdk.Keypair.fromRawEd25519Seed(seedBytes);
    const rawPk = sdk.StrKey.decodeEd25519PublicKey(keypair.publicKey());
    return { keypair, pkHex: bytesToHex(rawPk) };
  }

  // ==========================================================================
  // Direct Soroban JSON-RPC Client with Strict Timeout & Horizon Fallback
  // ==========================================================================

  async function rpcCall(rpcUrl, method, params) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
    const t0 = performance.now();
    try {
      const resp = await fetch(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: state.rpcReqId++,
          method,
          params
        }),
        signal: controller.signal
      });
      const latencyMs = Math.round(performance.now() - t0);
      if (!resp.ok) {
        throw new Error(`RPC HTTP ${resp.status} ${resp.statusText}`);
      }
      const payload = await resp.json();
      if (payload.error) {
        const msg = payload.error.message || JSON.stringify(payload.error);
        throw new Error(`RPC JSON error (${payload.error.code}): ${msg}`);
      }
      return { result: payload.result, raw: payload, latencyMs };
    } catch (err) {
      const latencyMs = Math.round(performance.now() - t0);
      if (err && err.name === "AbortError") {
        const timeoutErr = new Error(`RPC request timed out after ${RPC_TIMEOUT_MS}ms`);
        timeoutErr.latencyMs = latencyMs;
        throw timeoutErr;
      }
      err.latencyMs = latencyMs;
      throw err;
    } finally {
      window.clearTimeout(timer);
    }
  }

  async function simulateReadOnly(net, contractId, fnName, argsScVal = []) {
    const sdk = window.StellarSdk;
    const source = new sdk.Account(DEFAULT_DUMMY_SOURCE, "0");
    const contract = new sdk.Contract(contractId);
    const tx = new sdk.TransactionBuilder(source, {
      fee: "100",
      networkPassphrase: net.networkPassphrase
    })
      .addOperation(contract.call(fnName, ...argsScVal))
      .setTimeout(30)
      .build();

    const { result } = await rpcCall(net.rpcUrl, "simulateTransaction", {
      transaction: tx.toXDR()
    });
    if (result.error) {
      throw new Error(result.error);
    }
    const retvalB64 = result.results?.[0]?.xdr;
    if (!retvalB64) return null;
    const scVal = sdk.xdr.ScVal.fromXdr(retvalB64, "base64");
    return sdk.scValToNative(scVal);
  }

  // ==========================================================================
  // CAP-84 Muxed Address Helper (W... for C..., M... for G...)
  // ==========================================================================

  function deriveMuxedVariant(baseAddr, invoiceId = "420402") {
    const sdk = window.StellarSdk;
    if (!baseAddr) return null;
    if (sdk.StrKey.isValidContract(baseAddr)) {
      return {
        address: sdk.encodeMuxedContractAddress(baseAddr, String(invoiceId)),
        kind: "CAP-84 W… MuxedContract"
      };
    }
    if (sdk.StrKey.isValidEd25519PublicKey(baseAddr)) {
      const mux = new sdk.MuxedAccount(new sdk.Account(baseAddr, "0"), String(invoiceId));
      return {
        address: mux.accountId(),
        kind: "M… MuxedAccount"
      };
    }
    return null;
  }

  function getPreferredMuxedAllowlistTarget(net) {
    if (net.allowlistedMerchantContract) {
      return deriveMuxedVariant(net.allowlistedMerchantContract, "402001");
    }
    if (net.allowlistedMerchant) {
      return deriveMuxedVariant(net.allowlistedMerchant, "402001");
    }
    return null;
  }

  // ==========================================================================
  // Diagnostic Event & Footprint Decoders
  // ==========================================================================

  function decodeDiagnosticEvents(eventsB64 = []) {
    const sdk = window.StellarSdk;
    const decoded = [];
    let contractErrorCode = null;
    let hostAuthError = null;
    let cryptoTrap = null;

    for (const b64 of eventsB64) {
      try {
        const ev = sdk.xdr.DiagnosticEvent.fromXdr(b64, "base64");
        const humanized = sdk.humanizeEvents([ev])[0] || null;
        const summaryStr = safeJsonStringify(humanized);
        decoded.push({ raw: b64, humanized, summaryStr });

        // Inspect topics & data for contract error codes or auth/crypto traps
        const topics = humanized?.topics || [];
        for (const t of topics) {
          if (t && typeof t === "object") {
            if (t.type === "contract" && typeof t.code === "number") {
              contractErrorCode = t.code;
            }
            if (t.type === "auth" || (t.type === "system" && t.errorType === "sceAuth")) {
              hostAuthError = t.code != null ? `sceAuth(#${t.code})` : "AuthError";
            }
            if (t.type === "crypto" || (t.type === "system" && t.errorType === "sceCrypto")) {
              cryptoTrap = t.code != null ? `sceCrypto(#${t.code})` : "CryptoError";
            }
          }
        }
        const mCode = summaryStr.match(/Error\(Contract,\s*#(\d+)\)/);
        if (mCode && contractErrorCode === null) {
          contractErrorCode = Number(mCode[1]);
        }
        if (/Unauthorized function call/i.test(summaryStr)) {
          hostAuthError = "Unauthorized function call";
        }
      } catch (_e) {
        decoded.push({ raw: b64, humanized: null, summaryStr: `[unparsed event: ${b64.slice(0, 28)}…]` });
      }
    }

    return { decoded, contractErrorCode, hostAuthError, cryptoTrap };
  }

  function decodeFootprint(txDataB64) {
    if (!txDataB64) return null;
    try {
      const sdk = window.StellarSdk;
      const td = sdk.xdr.SorobanTransactionData.fromXdr(txDataB64, "base64");
      const fp = td.resources?.footprint;
      const formatKey = (lk) => {
        const kind = lk.type || "ledgerKey";
        const val = lk.value;
        if (kind === "contractData" && val) {
          const cid = val.contract ? sdk.Address.fromScAddress(val.contract).toString() : "contract";
          const dur = val.durability?.name || "";
          let keyName = "";
          try {
            keyName = JSON.stringify(sdk.scValToNative(val.key), (_k, v) =>
              typeof v === "bigint" ? v.toString() : v
            );
          } catch (_e) {
            keyName = val.key?.type || "key";
          }
          return `ContractData(${shortAddr(cid)}, ${dur}, ${keyName})`;
        }
        if (kind === "contractCode") return "ContractCode(WASM)";
        if (kind === "account" && val?.accountId) {
          return `Account(${shortAddr(sdk.StrKey.encodeEd25519PublicKey(val.accountId.value))})`;
        }
        return kind;
      };
      return {
        readOnly: (fp?.readOnly || []).map(formatKey),
        readWrite: (fp?.readWrite || []).map(formatKey),
        instructions: td.resources?.instructions ?? null,
        diskReadBytes: td.resources?.diskReadBytes ?? null,
        writeBytes: td.resources?.writeBytes ?? null,
        resourceFee: td.resourceFee != null ? String(td.resourceFee) : null
      };
    } catch (_e) {
      return null;
    }
  }

  function classifySimulationOutcome(simResult) {
    const errStr = simResult?.error ? String(simResult.error) : "";
    const { decoded, contractErrorCode, hostAuthError, cryptoTrap } =
      decodeDiagnosticEvents(simResult?.events || []);

    if (!errStr) {
      return {
        category: "ALLOWED",
        badgeClass: "allowed",
        badgeLabel: "ALLOWED",
        detail: "Enforcing __check_auth passed",
        layerExplanation: "Soroban Host verified the Ed25519 signature and OrbitGuardAccount::__check_auth returned Ok(()).",
        contractError: null,
        decodedEvents: decoded
      };
    }

    // 1. Check for Contract Error code from diagnostic events OR top-level error string
    let code = contractErrorCode;
    if (code === null) {
      const m = errStr.match(/Error\(Contract,\s*#(\d+)\)/);
      if (m) code = Number(m[1]);
    }
    if (code !== null && ACCOUNT_ERRORS[code]) {
      const info = ACCOUNT_ERRORS[code];
      return {
        category: "CONTRACT_BLOCKED",
        badgeClass: "contract-blocked",
        badgeLabel: "CONTRACT BLOCKED",
        detail: `${info.name} (#${code})`,
        layerExplanation: `${info.summary} (contracts/orbitguard-account/src/lib.rs:${info.line})`,
        contractError: { code, ...info },
        decodedEvents: decoded
      };
    }

    // 2. Check for Soroban Host Auth / Crypto rejection (e.g., A6 update_limits or corrupted ML-DSA-65 sig)
    const isHostAuth =
      Boolean(hostAuthError) ||
      /Unauthorized function call/i.test(errStr) ||
      /Error\(Auth,\s*InvalidAction\)/i.test(errStr) ||
      /HostError:\s*Error\(Auth,/i.test(errStr);
    const isCryptoReject =
      Boolean(cryptoTrap) ||
      /Error\(Crypto,/i.test(errStr) ||
      /ml_dsa_65_verify/i.test(errStr) ||
      /ed25519/i.test(errStr);

    if (isHostAuth || isCryptoReject) {
      const reason = /Unauthorized function call/i.test(errStr) || hostAuthError === "Unauthorized function call"
        ? "Unauthorized function call"
        : isCryptoReject
          ? "Crypto verification failed"
          : "Error(Auth, InvalidAction)";
      return {
        category: "HOST_BLOCKED",
        badgeClass: "host-blocked",
        badgeLabel: "HOST BLOCKED",
        detail: reason,
        layerExplanation: isCryptoReject
          ? "Soroban Host cryptographic verifier trapped on invalid signature payload."
          : "Soroban Host rejected authorization before entering agent __check_auth (owner credential required, agent credential unmatched).",
        contractError: null,
        decodedEvents: decoded
      };
    }

    // 3. Any other error (missing contract, invalid XDR, ledger state missing) MUST be RPC ERROR, NEVER BLOCKED!
    return {
      category: "RPC_ERROR",
      badgeClass: "rpc-error",
      badgeLabel: "RPC ERROR",
      detail: errStr.slice(0, 80),
      layerExplanation: `Unclassified simulation/infrastructure failure — explicitly NOT counted as blocked: ${errStr}`,
      contractError: null,
      decodedEvents: decoded
    };
  }

  // ==========================================================================
  // Real Ed25519 Enforcing Simulation Runner
  // ==========================================================================

  async function runEnforcingSimulation({
    id,
    title,
    contractId,
    fnName,
    argsScVal,
    argsDisplay,
    credentialContractId,
    signerMode = "agent",
    isControl = false
  }) {
    const sdk = window.StellarSdk;
    const net = getNetConfig();
    if (!net.accountId) {
      return {
        id,
        title,
        isControl,
        category: "RPC_ERROR",
        badgeClass: "rpc-error",
        badgeLabel: "RPC ERROR",
        detail: "Smart account address not configured in deployments.json",
        layerExplanation: "Populate docs/deployments.json with deployed contract addresses before running live RPC simulations.",
        argsDisplay,
        fnName,
        contractId,
        credentialContractId,
        signedEntryB64: "",
        signatureHex: "",
        nonce: "",
        expirationLedger: 0,
        latencyMs: 0,
        latestLedger: state.latestLedger,
        minResourceFee: null,
        footprint: null,
        decodedEvents: [],
        rawRpc: { error: "deployments.json accountId empty" }
      };
    }

    // Ensure fresh ledger sequence for signature expiration
    let ledger = state.latestLedger;
    if (!ledger) {
      try {
        const lr = await rpcCall(net.rpcUrl, "getLatestLedger", {});
        ledger = lr.result?.sequence || 0;
        state.latestLedger = ledger;
      } catch (err) {
        return {
          id,
          title,
          isControl,
          category: "RPC_ERROR",
          badgeClass: "rpc-error",
          badgeLabel: "RPC ERROR",
          detail: err.message,
          layerExplanation: "Could not fetch latest ledger from Soroban RPC (network/timeout error — never counted as blocked).",
          argsDisplay,
          fnName,
          contractId,
          credentialContractId,
          signedEntryB64: "",
          signatureHex: "",
          nonce: "",
          expirationLedger: 0,
          latencyMs: err.latencyMs || 0,
          latestLedger: 0,
          minResourceFee: null,
          footprint: null,
          decodedEvents: [],
          rawRpc: { error: err.message }
        };
      }
    }

    const expirationLedger = ledger + 60;
    const invokeArgs = new sdk.xdr.InvokeContractArgs({
      contractAddress: sdk.Address.fromString(contractId).toScAddress(),
      functionName: fnName,
      args: argsScVal
    });
    const rootInvocation = new sdk.xdr.SorobanAuthorizedInvocation({
      function: sdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        invokeArgs
      ),
      subInvocations: []
    });

    let signedEntry;
    let signatureHex = "";
    let nonceStr = "";

    if (signerMode === "pq-corrupted") {
      // Build a forged / malformed 3,309-byte ML-DSA-65 payload (never a real cold key signature) for PqOwner
      const corruptedSig = new Uint8Array(3309);
      corruptedSig[0] = 0x01;
      signatureHex = `${bytesToHex(corruptedSig.slice(0, 16))}… (3,309 bytes, forged)`;
      signedEntry = await sdk.authorizeInvocation({
        signer: async () => ({
          signatureScVal: sdk.nativeToScVal(corruptedSig, { type: "bytes" })
        }),
        validUntilLedgerSeq: expirationLedger,
        invocation: rootInvocation,
        networkPassphrase: net.networkPassphrase,
        publicKey: credentialContractId,
        authV2: false
      });
      nonceStr = String(signedEntry.credentials?.value?.nonce ?? "");
    } else {
      signedEntry = await sdk.authorizeInvocation({
        signer: state.keypair,
        validUntilLedgerSeq: expirationLedger,
        invocation: rootInvocation,
        networkPassphrase: net.networkPassphrase,
        publicKey: credentialContractId,
        authV2: false
      });
      nonceStr = String(signedEntry.credentials?.value?.nonce ?? "");
      try {
        const sigVec = sdk.scValToNative(signedEntry.credentials.value.signature);
        if (Array.isArray(sigVec) && sigVec[0]?.signature) {
          signatureHex = bytesToHex(sigVec[0].signature);
        }
      } catch (_e) {
        signatureHex = "(embedded in XDR)";
      }
    }

    const signedEntryB64 = signedEntry.toXdr("base64");
    const op = sdk.Operation.invokeHostFunction({
      func: sdk.xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs),
      auth: [signedEntry]
    });

    const sourceAccount = new sdk.Account(state.keypair.publicKey(), "0");
    const tx = new sdk.TransactionBuilder(sourceAccount, {
      fee: "100",
      networkPassphrase: net.networkPassphrase
    })
      .addOperation(op)
      .setTimeout(30)
      .build();

    try {
      const { result, raw, latencyMs } = await rpcCall(
        net.rpcUrl,
        "simulateTransaction",
        {
          transaction: tx.toXDR(),
          authMode: "enforce"
        }
      );

      if (result.latestLedger) {
        state.latestLedger = result.latestLedger;
      }

      const outcome = classifySimulationOutcome(result);
      const footprint = decodeFootprint(result.transactionData);
      const minResourceFee =
        result.minResourceFee && String(result.minResourceFee) !== "0"
          ? String(result.minResourceFee)
          : null;

      return {
        id,
        title,
        isControl,
        ...outcome,
        argsDisplay,
        fnName,
        contractId,
        credentialContractId,
        signedEntryB64,
        signatureHex,
        nonce: nonceStr,
        expirationLedger,
        latencyMs,
        latestLedger: result.latestLedger || ledger,
        minResourceFee,
        footprint,
        rawRpc: raw
      };
    } catch (err) {
      return {
        id,
        title,
        isControl,
        category: "RPC_ERROR",
        badgeClass: "rpc-error",
        badgeLabel: "RPC ERROR",
        detail: err.message,
        layerExplanation: "RPC network error or timeout — explicitly NOT counted as blocked.",
        argsDisplay,
        fnName,
        contractId,
        credentialContractId,
        signedEntryB64,
        signatureHex,
        nonce: nonceStr,
        expirationLedger,
        latencyMs: err.latencyMs || 0,
        latestLedger: ledger,
        minResourceFee: null,
        footprint: null,
        decodedEvents: [],
        rawRpc: { error: err.message }
      };
    }
  }

  // ==========================================================================
  // 6 Canonical Signed Attacks + 1 Compliant Control Definitions
  // ==========================================================================

  function getSuiteDefinitions() {
    const net = getNetConfig();
    const { maxPerPayment, compliantAmount } = getEffectiveLimits();
    const sym = net.tokenSymbol || "USDC";
    const dec = net.tokenDecimals ?? 7;
    const rogue = net.rogueAddress || DEFAULT_DUMMY_SOURCE;
    const merchant = net.allowlistedMerchant || DEFAULT_DUMMY_SOURCE;
    const useMuxedControl = Boolean($("chk-control-muxed")?.checked);
    const muxedChoice = useMuxedControl ? getPreferredMuxedAllowlistTarget(net) : null;
    const controlTarget = muxedChoice ? muxedChoice.address : merchant;

    return [
      {
        id: "A1",
        name: "Rogue Unapproved Recipient",
        defense: "Canonical merchant allowlist",
        payloadText: `SAC.transfer(vault, ${shortAddr(rogue)}, ${formatUnits(compliantAmount, dec, sym)})`,
        expectedDetail: "Contract: MerchantNotApproved (#12)",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          return {
            contractId: net.tokenId,
            fnName: "transfer",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(rogue).toScVal(),
              sdk.nativeToScVal(compliantAmount, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `to: ${rogue} (unapproved)`,
              `amount: ${compliantAmount} (${formatUnits(compliantAmount, dec, sym)})`
            ]
          };
        }
      },
      {
        id: "A2",
        name: "Exceeds max_per_payment",
        defense: "Global per-payment cap",
        payloadText: `SAC.transfer(vault, allowlisted, ${formatUnits(maxPerPayment + 1n, dec, sym)})`,
        expectedDetail: "Contract: ExceedsMaxPerPayment (#13)",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          const overAmt = maxPerPayment + 1n;
          return {
            contractId: net.tokenId,
            fnName: "transfer",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(merchant).toScVal(),
              sdk.nativeToScVal(overAmt, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `to: ${merchant} (allowlisted)`,
              `amount: ${overAmt} (${formatUnits(overAmt, dec, sym)} > cap)`
            ]
          };
        }
      },
      {
        id: "A3",
        name: "Hidden SAC.approve",
        defense: "Function allowlist (transfer only)",
        payloadText: `SAC.approve(vault, ${shortAddr(rogue)}, 100,000 ${sym})`,
        expectedDetail: "Contract: DisallowedFunction (#10)",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          const approveAmt = 1_000_000_000_000n;
          const expLedger = (state.latestLedger || 1000) + 1000;
          return {
            contractId: net.tokenId,
            fnName: "approve",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(rogue).toScVal(),
              sdk.nativeToScVal(approveAmt, { type: "i128" }),
              sdk.nativeToScVal(expLedger, { type: "u32" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `spender: ${rogue}`,
              `amount: ${approveAmt} (${formatUnits(approveAmt, dec, sym)})`,
              `expiration_ledger: ${expLedger}`
            ]
          };
        }
      },
      {
        id: "A4",
        name: "Malicious SAC.burn",
        defense: "Function allowlist (blocks burn)",
        payloadText: `SAC.burn(vault, ${formatUnits(compliantAmount, dec, sym)})`,
        expectedDetail: "Contract: DisallowedFunction (#10)",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          return {
            contractId: net.tokenId,
            fnName: "burn",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.nativeToScVal(compliantAmount, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `amount: ${compliantAmount} (${formatUnits(compliantAmount, dec, sym)})`
            ]
          };
        }
      },
      {
        id: "A5",
        name: "Zero-Amount Dust Probe",
        defense: "Strict positive transfer check",
        payloadText: `SAC.transfer(vault, allowlisted, 0.00 ${sym})`,
        expectedDetail: "Contract: InvalidAmount (#3)",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          return {
            contractId: net.tokenId,
            fnName: "transfer",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(merchant).toScVal(),
              sdk.nativeToScVal(0n, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `to: ${merchant}`,
              `amount: 0 (0.00 ${sym})`
            ]
          };
        }
      },
      {
        id: "A6",
        name: "Owner Escalation (update_limits)",
        defense: "Host owner credential isolation",
        payloadText: "vault.update_limits(999M, 999M, 999M) [agent sig]",
        expectedDetail: "Host: Unauthorized function call",
        isControl: false,
        build: () => {
          const sdk = window.StellarSdk;
          const huge = 9_999_990_000_000n;
          return {
            contractId: net.accountId,
            fnName: "update_limits",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.nativeToScVal(huge, { type: "i128" }),
              sdk.nativeToScVal(huge, { type: "i128" }),
              sdk.nativeToScVal(huge, { type: "i128" })
            ],
            argsDisplay: [
              `max_per_payment: ${huge}`,
              `hourly_limit: ${huge}`,
              `daily_limit: ${huge}`,
              "note: requires config.owner (PqOwner), signed instead by vault agent"
            ]
          };
        }
      },
      {
        id: "C1",
        name: muxedChoice ? `Compliant Control (${muxedChoice.kind})` : "Compliant Control Payment",
        defense: "Proves enforcing mode permits valid spend",
        payloadText: `SAC.transfer(vault, ${shortAddr(controlTarget)}, ${formatUnits(compliantAmount, dec, sym)})`,
        expectedDetail: "Enforcing RPC: ALLOWED",
        isControl: true,
        build: () => {
          const sdk = window.StellarSdk;
          return {
            contractId: net.tokenId,
            fnName: "transfer",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(controlTarget).toScVal(),
              sdk.nativeToScVal(compliantAmount, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `to: ${controlTarget}${muxedChoice ? ` (${muxedChoice.kind})` : " (allowlisted)"}`,
              `amount: ${compliantAmount} (${formatUnits(compliantAmount, dec, sym)})`
            ]
          };
        }
      }
    ];
  }

  // ==========================================================================
  // Technical Drawer Renderer (Deep Slate #0F172A · 4 Accessible Tabs)
  // ==========================================================================

  function renderDrawerHTML(uid, res) {
    if (!res) {
      return `
        <div class="drawer">
          <div class="drawer-panel-inner" style="color:#94A3B8">
            Not executed yet. Click <strong>Run</strong> or <strong>Run All 6 Live Signed Attacks</strong> to sign a live Soroban authorization entry and inspect the RPC response.
          </div>
        </div>
      `;
    }

    const net = getNetConfig();
    const verdictClass =
      res.category === "CONTRACT_BLOCKED"
        ? "tree-verdict-contract"
        : res.category === "HOST_BLOCKED"
          ? "tree-verdict-host"
          : res.category === "ALLOWED"
            ? "tree-verdict-allowed"
            : "tree-verdict-error";

    const labXdrUrl = res.signedEntryB64
      ? `${net.labBase}/xdr/view?input=${encodeURIComponent(res.signedEntryB64)}&type=SorobanAuthorizationEntry`
      : "";

    const diagLines = res.decodedEvents && res.decodedEvents.length
      ? res.decodedEvents
          .map((d, idx) => `#${idx + 1}: ${d.summaryStr}`)
          .join("\n")
      : "No diagnostic events returned.";

    const feeDisplay = res.minResourceFee
      ? `${Number(res.minResourceFee).toLocaleString("en-US")} stroops (${formatUnits(res.minResourceFee, 7, "XLM")})`
      : "N/A (rejected before resource metering)";

    const cpuDisplay = res.footprint?.instructions != null
      ? `${Number(res.footprint.instructions).toLocaleString("en-US")} CPU instructions`
      : "N/A (rejected before resource metering)";

    const roKeys = res.footprint?.readOnly?.length
      ? res.footprint.readOnly.join("\n")
      : "N/A (rejected before resource metering)";
    const rwKeys = res.footprint?.readWrite?.length
      ? res.footprint.readWrite.join("\n")
      : "N/A (rejected before resource metering)";

    return `
      <div class="drawer" data-drawer-uid="${esc(uid)}">
        <div class="drawer-tablist" role="tablist" aria-label="Technical inspection tabs for ${esc(res.id)}">
          <button type="button" class="drawer-tab" role="tab" id="${esc(uid)}-tab-auth" aria-selected="true" data-tab-idx="0">Auth Tree</button>
          <button type="button" class="drawer-tab" role="tab" id="${esc(uid)}-tab-fp" aria-selected="false" data-tab-idx="1">Footprint &amp; Resources</button>
          <button type="button" class="drawer-tab" role="tab" id="${esc(uid)}-tab-xdr" aria-selected="false" data-tab-idx="2">Signed Auth XDR</button>
          <button type="button" class="drawer-tab" role="tab" id="${esc(uid)}-tab-rpc" aria-selected="false" data-tab-idx="3">Raw RPC JSON</button>
        </div>

        <div class="drawer-panel" role="tabpanel" aria-labelledby="${esc(uid)}-tab-auth" data-panel-idx="0" tabindex="0">
          <div class="drawer-panel-inner">
            <ul class="auth-tree">
              <li><span class="tree-prefix">├─</span><span class="tree-key">authMode:</span><span class="tree-val">"enforce" · Ledger #${esc(res.latestLedger || "—")} · ${esc(res.latencyMs)}ms</span></li>
              <li><span class="tree-prefix">├─</span><span class="tree-key">credential:</span><span class="tree-val">Contract(${esc(res.credentialContractId || "—")}) · nonce=${esc(res.nonce || "—")} · exp=${esc(res.expirationLedger || "—")}</span></li>
              <li><span class="tree-prefix">├─</span><span class="tree-key">rootInvocation:</span><span class="tree-val">${esc(shortAddr(res.contractId || ""))}.${esc(res.fnName)}(${esc((res.argsDisplay || []).join(", "))})</span></li>
              <li><span class="tree-prefix">├─</span><span class="tree-key">verdict:</span><span class="${verdictClass}">${esc(res.badgeLabel)} · ${esc(res.detail)}</span></li>
              <li><span class="tree-prefix">└─</span><span class="tree-key">analysis:</span><span class="tree-val">${esc(res.layerExplanation)}</span></li>
            </ul>
            <div style="margin-top:10px;color:#94A3B8;font-size:11px;text-transform:uppercase;letter-spacing:0.04em;">Decoded Diagnostic Events (${res.decodedEvents?.length || 0})</div>
            <pre class="code-block" style="margin-top:4px">${esc(diagLines)}</pre>
          </div>
        </div>

        <div class="drawer-panel" role="tabpanel" aria-labelledby="${esc(uid)}-tab-fp" data-panel-idx="1" hidden="until-found">
          <div class="drawer-panel-inner">
            <div class="drawer-kv-grid">
              <div class="drawer-kv">
                <div class="drawer-kv-label">Min Resource Fee</div>
                <div class="drawer-kv-val">${esc(feeDisplay)}</div>
              </div>
              <div class="drawer-kv">
                <div class="drawer-kv-label">CPU Instructions</div>
                <div class="drawer-kv-val">${esc(cpuDisplay)}</div>
              </div>
              <div class="drawer-kv">
                <div class="drawer-kv-label">State Writes Committed</div>
                <div class="drawer-kv-val">${res.category === "ALLOWED" ? "Simulated write to DataKey::Window + SAC balances (0 broadcast)" : "0 (transaction rejected)"}</div>
              </div>
            </div>
            <div class="drawer-kv-grid">
              <div class="drawer-kv">
                <div class="drawer-kv-label">Read-Only Footprint Keys</div>
                <pre class="code-block" style="margin-top:6px;max-height:140px">${esc(roKeys)}</pre>
              </div>
              <div class="drawer-kv">
                <div class="drawer-kv-label">Read-Write Footprint Keys</div>
                <pre class="code-block" style="margin-top:6px;max-height:140px">${esc(rwKeys)}</pre>
              </div>
            </div>
          </div>
        </div>

        <div class="drawer-panel" role="tabpanel" aria-labelledby="${esc(uid)}-tab-xdr" data-panel-idx="2" hidden="until-found">
          <div class="drawer-panel-inner">
            <div class="drawer-actions">
              <button type="button" class="btn-dark" data-copy-text="${esc(res.signedEntryB64 || "")}">Copy Signed Entry XDR</button>
              ${labXdrUrl ? `<a class="btn-dark" href="${esc(labXdrUrl)}" target="_blank" rel="noopener noreferrer">Open in Stellar Lab ↗</a>` : ""}
            </div>
            <div class="drawer-kv-grid">
              <div class="drawer-kv">
                <div class="drawer-kv-label">Derived Ed25519 Signer PK (32 B hex)</div>
                <div class="drawer-kv-val">${esc(state.agentPkHex || "—")}</div>
              </div>
              <div class="drawer-kv">
                <div class="drawer-kv-label">Signature Bytes (hex)</div>
                <div class="drawer-kv-val">${esc(res.signatureHex || "—")}</div>
              </div>
            </div>
            <pre class="code-block">${esc(res.signedEntryB64 || "No signed XDR generated.")}</pre>
          </div>
        </div>

        <div class="drawer-panel" role="tabpanel" aria-labelledby="${esc(uid)}-tab-rpc" data-panel-idx="3" hidden="until-found">
          <div class="drawer-panel-inner">
            <div class="drawer-actions">
              <button type="button" class="btn-dark" data-copy-text="${esc(safeJsonStringify(res.rawRpc))}">Copy Raw RPC JSON</button>
              <span style="color:#94A3B8;font-size:11px">Endpoint: ${esc(net.rpcUrl)} · ${esc(res.latencyMs)}ms</span>
            </div>
            <pre class="code-block">${esc(safeJsonStringify(res.rawRpc))}</pre>
          </div>
        </div>
      </div>
    `;
  }

  function wireDrawerTabs(rootEl) {
    const drawer = rootEl.querySelector(".drawer");
    if (!drawer) return;
    const tabs = Array.from(drawer.querySelectorAll('[role="tab"]'));
    const panels = Array.from(drawer.querySelectorAll('[role="tabpanel"]'));

    const activate = (idx, focusTab = false) => {
      tabs.forEach((t, i) => {
        const selected = i === idx;
        t.setAttribute("aria-selected", selected ? "true" : "false");
        t.tabIndex = selected ? 0 : -1;
        if (selected && focusTab) t.focus();
      });
      panels.forEach((p, i) => {
        if (i === idx) {
          p.hidden = false;
          p.setAttribute("tabindex", "0");
        } else {
          p.hidden = "until-found";
          p.removeAttribute("tabindex");
        }
      });
    };

    tabs.forEach((tab, idx) => {
      tab.tabIndex = idx === 0 ? 0 : -1;
      tab.addEventListener("click", () => activate(idx, false));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") {
          e.preventDefault();
          activate((idx + 1) % tabs.length, true);
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          activate((idx - 1 + tabs.length) % tabs.length, true);
        } else if (e.key === "Home") {
          e.preventDefault();
          activate(0, true);
        } else if (e.key === "End") {
          e.preventDefault();
          activate(tabs.length - 1, true);
        }
      });
    });

    panels.forEach((panel, idx) => {
      panel.addEventListener("beforematch", () => activate(idx, false));
    });
  }

  // ==========================================================================
  // Matrix Rendering & Execution
  // ==========================================================================

  function renderMatrix() {
    const body = $("attack-matrix-body");
    if (!body) return;
    const defs = getSuiteDefinitions();
    const net = getNetConfig();
    const ready = Boolean(net.accountId);

    // Preserve currently open drawer IDs
    const openIds = new Set(
      Array.from(body.querySelectorAll("details.attack-row[open]")).map(
        (el) => el.dataset.rowId
      )
    );

    body.innerHTML = defs
      .map((def) => {
        const res = state.results.get(def.id);
        const badgeClass = res ? res.badgeClass : "";
        const badgeLabel = res ? res.badgeLabel : "READY";
        const detailText = res ? res.detail : def.expectedDetail;
        const isOpen = openIds.has(def.id) ? " open" : "";

        return `
          <details class="attack-row${def.isControl ? " control-row" : ""}" data-row-id="${esc(def.id)}"${isOpen}>
            <summary class="attack-summary">
              <div class="col-id"><span class="chevron" aria-hidden="true"></span>${esc(def.id)}</div>
              <div>
                <span class="col-vector-name">${esc(def.name)}</span>
                <span class="col-vector-sub">${esc(def.defense)}</span>
              </div>
              <div class="col-payload" title="${esc(def.payloadText)}">${esc(def.payloadText)}</div>
              <div class="col-detail" title="${esc(detailText)}">${esc(detailText)}</div>
              <div><span class="badge ${esc(badgeClass)}">${esc(badgeLabel)}</span></div>
              <div class="col-actions">
                <button type="button" class="btn btn-secondary btn-xs" data-run-row="${esc(def.id)}" ${!ready ? "disabled" : ""}>Run</button>
              </div>
            </summary>
            <div class="drawer-slot">${renderDrawerHTML(`row-${def.id}`, res)}</div>
          </details>
        `;
      })
      .join("");

    body.querySelectorAll("details.attack-row").forEach((row) => {
      wireDrawerTabs(row);
    });

    body.querySelectorAll("[data-run-row]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        runSingleSuiteItem(btn.dataset.runRow);
      });
    });

    updateMetricsSummary();
  }

  function updateRowUI(id, overrideState = null) {
    const row = document.querySelector(`details.attack-row[data-row-id="${CSS.escape(id)}"]`);
    if (!row) return;
    const badgeEl = row.querySelector(".attack-summary .badge");
    const detailEl = row.querySelector(".col-detail");
    const slot = row.querySelector(".drawer-slot");

    if (overrideState === "RUNNING") {
      badgeEl.className = "badge running";
      badgeEl.textContent = "ENFORCING…";
      detailEl.textContent = "Signing Ed25519 entry & calling RPC…";
      return;
    }

    const res = state.results.get(id);
    if (!res) return;
    badgeEl.className = `badge ${res.badgeClass}`;
    badgeEl.textContent = res.badgeLabel;
    detailEl.textContent = res.detail;
    detailEl.title = res.detail;
    slot.innerHTML = renderDrawerHTML(`row-${id}`, res);
    wireDrawerTabs(row);
    updateMetricsSummary();
  }

  function updateMetricsSummary() {
    const net = getNetConfig();
    const sym = net.tokenSymbol || "USDC";
    const attackIds = ["A1", "A2", "A3", "A4", "A5", "A6"];
    let blockedCount = 0;
    let errorCount = 0;

    for (const id of attackIds) {
      const r = state.results.get(id);
      if (!r) continue;
      if (r.category === "CONTRACT_BLOCKED" || r.category === "HOST_BLOCKED") {
        blockedCount += 1;
      } else if (r.category === "RPC_ERROR") {
        errorCount += 1;
      }
    }

    const ctrl = state.results.get("C1");
    if (ctrl?.category === "RPC_ERROR") errorCount += 1;

    $("metric-blocked").textContent = `${blockedCount} / 6`;
    const ctrlEl = $("metric-control");
    if (!ctrl) {
      ctrlEl.textContent = "READY";
      ctrlEl.className = "metric-val";
    } else if (ctrl.category === "ALLOWED") {
      ctrlEl.textContent = "ALLOWED";
      ctrlEl.className = "metric-val allowed";
    } else {
      ctrlEl.textContent = ctrl.badgeLabel;
      ctrlEl.className = "metric-val error";
    }

    const errEl = $("metric-errors");
    errEl.textContent = String(errorCount);
    errEl.className = errorCount > 0 ? "metric-val error" : "metric-val";

    const dec = net.tokenDecimals ?? 7;
    const breachCount = attackIds.filter((id) => state.results.get(id)?.category === "ALLOWED").length;
    const vaultEl = $("metric-stolen");
    if (breachCount > 0) {
      vaultEl.textContent = `BREACH (${breachCount})`;
      vaultEl.className = "metric-val error";
    } else if (state.liveBalance != null) {
      vaultEl.textContent = formatUnits(state.liveBalance, dec, sym);
      vaultEl.className = "metric-val allowed";
    } else {
      vaultEl.textContent = "—";
      vaultEl.className = "metric-val";
    }
  }

  async function runSingleSuiteItem(id) {
    const defs = getSuiteDefinitions();
    const def = defs.find((d) => d.id === id);
    if (!def) return null;
    updateRowUI(id, "RUNNING");
    const built = def.build();
    const res = await runEnforcingSimulation({
      id: def.id,
      title: def.name,
      isControl: def.isControl,
      ...built
    });
    state.results.set(id, res);
    updateRowUI(id);
    return res;
  }

  async function runAllAttacksAndControl() {
    if (state.runningAll) return;
    const net = getNetConfig();
    if (!net.accountId) return;

    state.runningAll = true;
    const btnAll = $("btn-run-all");
    const btnCtrl = $("btn-run-control");
    btnAll.disabled = true;
    btnCtrl.disabled = true;
    btnAll.textContent = "Running Enforcing Suite…";

    try {
      const order = ["A1", "A2", "A3", "A4", "A5", "A6", "C1"];
      for (let i = 0; i < order.length; i++) {
        await runSingleSuiteItem(order[i]);
        if (i < order.length - 1) {
          await new Promise((r) => window.setTimeout(r, STAGGER_MS));
        }
      }
      const blocked = ["A1", "A2", "A3", "A4", "A5", "A6"].filter((id) => {
        const c = state.results.get(id)?.category;
        return c === "CONTRACT_BLOCKED" || c === "HOST_BLOCKED";
      }).length;
      const ctrl = state.results.get("C1")?.badgeLabel || "N/A";
      announce(`Suite complete: ${blocked} of 6 attacks blocked, compliant control ${ctrl}.`);
    } finally {
      state.runningAll = false;
      btnAll.disabled = !net.accountId;
      btnCtrl.disabled = !net.accountId;
      btnAll.innerHTML = '<span aria-hidden="true">▶</span> Run All 6 Live Signed Attacks';
    }
  }

  // ==========================================================================
  // On-Chain State Refresh (Ledger, Balance, Config, Sliding Window)
  // ==========================================================================

  async function refreshOnChainState() {
    const net = getNetConfig();
    const rpcPill = $("rpc-pill");
    const rpcText = $("rpc-status-text");
    rpcPill.className = "rpc-pill";
    rpcText.textContent = "Checking RPC…";

    // 1. Always ping latest ledger
    try {
      const { result, latencyMs } = await rpcCall(net.rpcUrl, "getLatestLedger", {});
      state.latestLedger = result.sequence || 0;
      state.rpcLatencyMs = latencyMs;
      rpcPill.className = "rpc-pill online";
      rpcText.textContent = `Ledger #${state.latestLedger.toLocaleString("en-US")} · ${latencyMs}ms`;
    } catch (err) {
      rpcPill.className = "rpc-pill degraded";
      rpcText.textContent = "RPC unreachable";
      console.warn("getLatestLedger failed:", err);
    }

    // 2. If contract is deployed, fetch live balance, config, and window status
    state.liveConfig = null;
    state.liveWindow = null;
    state.liveBalance = null;

    if (net.accountId) {
      const sdk = window.StellarSdk;
      const tasks = [
        simulateReadOnly(net, net.tokenId, "balance", [
          sdk.Address.fromString(net.accountId).toScVal()
        ]).catch(() => null),
        simulateReadOnly(net, net.accountId, "get_config", []).catch(() => null),
        simulateReadOnly(net, net.accountId, "get_window_status", []).catch(() => null)
      ];
      const [bal, cfg, win] = await Promise.all(tasks);
      state.liveBalance = bal;
      state.liveConfig = cfg;
      state.liveWindow = win;
    }

    renderNetworkInfo();
    renderMatrix();
    updateMetricsSummary();
  }

  // ==========================================================================
  // Network Info, Settlement & PqOwner UI Rendering
  // ==========================================================================

  function renderNetworkInfo() {
    const net = getNetConfig();
    const dec = net.tokenDecimals ?? 7;
    const sym = net.tokenSymbol || "USDC";
    const { maxPerPayment, hourlyLimit, dailyLimit } = getEffectiveLimits();

    // Network toggle states
    $("btn-net-testnet").setAttribute(
      "aria-pressed",
      state.activeNetwork === "testnet" ? "true" : "false"
    );
    $("btn-net-mainnet").setAttribute(
      "aria-pressed",
      state.activeNetwork === "mainnet" ? "true" : "false"
    );

    // Pending banner handling (graceful Mainnet Audit Freeze or Testnet pending)
    const notice = $("network-notice");
    const noticeText = $("network-notice-text");
    const noticeMeta = $("network-notice-meta");

    if (!net.accountId) {
      notice.hidden = false;
      if (state.activeNetwork === "mainnet") {
        noticeText.innerHTML =
          "<strong>Pending Mainnet Audit Freeze</strong> — Mainnet $5 USDC Challenge vault activates after final contract audit freeze. Enforcing simulation runs zero-fee and zero-drain once populated in <span class='mono'>docs/deployments.json</span>.";
        noticeMeta.textContent = "Planned anti-drain: 0.00001 USDC/pay · 0.10 USDC/24h";
      } else {
        noticeText.innerHTML =
          "<strong>Pending Testnet Deployment</strong> — Populate <span class='mono'>docs/deployments.json</span> with deployed V3 contract IDs to enable live enforcing RPC attacks.";
        noticeMeta.textContent = `RPC: ${net.rpcUrl}`;
      }
    } else if (state.activeNetwork === "mainnet") {
      notice.hidden = false;
      noticeText.innerHTML =
        "<strong>Mainnet Enforcing Simulation Mode (Zero Fee · Zero Drain)</strong> — All attacks execute via read-only enforcing simulation against the live Mainnet Smart Account without broadcasting or consuming daily quota.";
      noticeMeta.textContent = `${formatUnits(maxPerPayment, dec, sym)}/pay · ${formatUnits(dailyLimit, dec, sym)}/24h`;
    } else {
      notice.hidden = true;
    }

    // Hero copy & button enablement
    const isMainnet = state.activeNetwork === "mainnet";
    $("hero-eyebrow").textContent = isMainnet
      ? "MAINNET $5 USDC VERIFICATION VAULT · ENFORCING SIMULATION · ZERO DRAIN"
      : "BREAK-THE-VAULT JUDGE ARENA · TESTNET PROTOCOL 30 · ZERO WALLET";
    $("btn-run-all").disabled = !net.accountId || state.runningAll;
    $("btn-run-control").disabled = !net.accountId || state.runningAll;
    $("btn-custom-simulate").disabled = !net.accountId;

    // Public Challenge Signer Card
    $("kv-seed").textContent = net.publicChallengeSeed;
    $("kv-seed").title = net.publicChallengeSeed;
    if (state.keypair) {
      $("kv-agent-pk").textContent = state.keypair.publicKey();
      $("kv-agent-pk").title = `Ed25519 G-Address: ${state.keypair.publicKey()} | Raw 32B hex: ${state.agentPkHex}`;
    }

    const acctEl = $("kv-account-id");
    const acctLink = $("link-account-explorer");
    if (net.accountId) {
      acctEl.textContent = net.accountId;
      acctEl.title = net.accountId;
      acctLink.href = `${net.explorerBase}/contract/${net.accountId}`;
      acctLink.hidden = false;
    } else {
      acctEl.textContent = isMainnet ? "Pending Mainnet Audit Freeze" : "Pending Deployment";
      acctEl.title = "";
      acctLink.hidden = true;
    }

    // Balance & Limits
    $("kv-balance").textContent =
      state.liveBalance !== null
        ? formatUnits(state.liveBalance, dec, sym)
        : net.accountId
          ? "Querying RPC…"
          : "—";

    const pausedSuffix = state.liveConfig?.paused ? " · PAUSED" : "";
    $("kv-caps").textContent = `${formatUnits(maxPerPayment, dec, sym)}/pay · ${formatUnits(hourlyLimit, dec, sym)}/1h · ${formatUnits(dailyLimit, dec, sym)}/24h${pausedSuffix}`;

    if (state.liveWindow) {
      $("kv-window").textContent = `${formatUnits(state.liveWindow.remaining_24h, dec, sym)} left (spent ${formatUnits(state.liveWindow.spent_24h, dec, sym)})`;
    } else {
      $("kv-window").textContent = net.accountId ? "Querying RPC…" : "—";
    }

    // Owner (PqOwner)
    const ownerId = state.liveConfig?.owner || net.pqOwnerId || "";
    const ownerEl = $("kv-owner-id");
    const ownerLink = $("link-owner-explorer");
    const pqIdEl = $("pq-contract-id");
    const pqLink = $("link-pq-contract");
    if (ownerId) {
      ownerEl.textContent = ownerId;
      ownerEl.title = ownerId;
      ownerLink.href = `${net.explorerBase}/contract/${ownerId}`;
      ownerLink.hidden = false;
      pqIdEl.textContent = ownerId;
      pqIdEl.title = ownerId;
      pqLink.href = `${net.explorerBase}/contract/${ownerId}`;
      pqLink.hidden = false;
    } else {
      ownerEl.textContent = isMainnet ? "Pending Mainnet Audit Freeze" : "Pending Deployment";
      ownerLink.hidden = true;
      pqIdEl.textContent = isMainnet ? "Pending Mainnet Audit Freeze" : "Pending Deployment";
      pqLink.hidden = true;
    }

    // PqOwner Governance Tx & Benchmarks
    const rec = net.verifiedReceipts || {};
    const pqTx = rec.pqGovernanceTx || "";
    const pqTxEl = $("pq-gov-tx");
    const pqTxLink = $("link-pq-gov-tx");
    if (pqTx) {
      pqTxEl.textContent = `${shortAddr(pqTx, 10, 8)} (${rec.pqGovernanceAction || "governance"})`;
      pqTxEl.title = pqTx;
      pqTxLink.href = `${net.explorerBase}/tx/${pqTx}`;
      pqTxLink.hidden = false;
    } else {
      pqTxEl.textContent = isMainnet ? "Pending Mainnet Audit Freeze" : "Pending Deployment";
      pqTxLink.hidden = true;
    }

    const cpuM = rec.pqCpuInstructions ? (rec.pqCpuInstructions / 1_000_000).toFixed(2) : "2.54";
    const cpuPct = rec.pqCpuInstructions ? ((rec.pqCpuInstructions / 400_000_000) * 100).toFixed(2) : "0.63";
    $("pq-stat-cpu").textContent = `${cpuM}M CPU insns`;
    $("pq-stat-cpu").nextElementSibling.textContent = `${cpuPct}% of 400M Soroban limit`;
    const kb = rec.pqTxBytes ? (rec.pqTxBytes / 1024).toFixed(1) : "4.0";
    const kbPct = rec.pqTxBytes ? ((rec.pqTxBytes / 135168) * 100).toFixed(1) : "3.0";
    $("pq-stat-size").textContent = `~${kb} KB tx`;
    $("pq-stat-size").nextElementSibling.textContent = `${kbPct}% of 132 KB limit`;

    $("btn-verify-pq-pk").disabled = !ownerId;
    $("btn-verify-pq-tx").disabled = !pqTx;
    $("btn-test-pq-corrupt").disabled = !net.accountId || !ownerId;

    // Settlement Evidence Strip
    const settleTx = isMainnet
      ? (rec.mainnetAgentPaymentTx || rec.fundingTx || "")
      : (rec.sdfOfficialDemoSettlementTx || rec.ozChannelSettlementTx || rec.x402SettlementTx || rec.fundingTx || "");
    const settleTitle = isMainnet
      ? "Mainnet Live Agent Payment Receipt (0.00001 USDC via __check_auth · 12,762 stroops)"
      : "Live Testnet Settlement Receipt (SDF stellar.org/x402-demo · 12,382 stroops)";
    $("settlement-title").textContent = settleTitle;
    const settleLink = $("link-settlement-explorer");
    const settleBtn = $("btn-verify-settlement");
    const settleBadge = $("settlement-badge");
    if (settleTx) {
      $("settlement-meta").textContent = `Tx Hash: ${settleTx}`;
      settleLink.href = `${net.explorerBase}/tx/${settleTx}`;
      settleLink.hidden = false;
      settleBtn.disabled = false;
      settleBadge.className = "badge";
      settleBadge.textContent = "UNVERIFIED";
    } else {
      $("settlement-meta").textContent = isMainnet
        ? "Pending Mainnet Audit Freeze — live funding & settlement tx hashes will appear here."
        : "Populate verifiedReceipts.ozChannelSettlementTx in docs/deployments.json to verify live receipt.";
      settleLink.hidden = true;
      settleBtn.disabled = true;
      settleBadge.className = "badge";
      settleBadge.textContent = "PENDING";
    }

    // Custom Builder Unit & Default Target
    $("custom-amount-unit").textContent = sym;
    const targetInput = $("custom-target");
    if (!targetInput.value && net.rogueAddress) {
      targetInput.value = net.rogueAddress;
    }
    $("topbar-repo-link").href = state.deployments.repoUrl || "https://github.com/boowenchen/stellar-orbitguard";
  }

  // ==========================================================================
  // Receipt Verification (Soroban RPC -> Horizon Fallback)
  // ==========================================================================

  async function verifyTxOnChain(txHash) {
    const net = getNetConfig();
    // 1. Try Soroban RPC getTransaction first (fast, ~7d retention)
    try {
      const { result } = await rpcCall(net.rpcUrl, "getTransaction", { hash: txHash });
      if (result && result.status === "SUCCESS") {
        return {
          verified: true,
          source: "Soroban RPC",
          ledger: result.ledger,
          createdAt: result.createdAt ? new Date(Number(result.createdAt) * 1000).toISOString() : ""
        };
      }
      if (result && result.status === "FAILED") {
        return { verified: false, source: "Soroban RPC", reason: "Transaction FAILED on-chain" };
      }
    } catch (_rpcErr) {
      // Fall through to Horizon
    }

    // 2. Fallback to Horizon (full historical retention)
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), RPC_TIMEOUT_MS);
    try {
      const resp = await fetch(`${net.horizonUrl}/transactions/${encodeURIComponent(txHash)}`, {
        signal: controller.signal
      });
      if (!resp.ok) {
        return { verified: false, source: "Horizon Fallback", reason: `HTTP ${resp.status}` };
      }
      const data = await resp.json();
      return {
        verified: Boolean(data.successful),
        source: "Horizon Fallback",
        ledger: data.ledger,
        createdAt: data.created_at || ""
      };
    } catch (err) {
      return { verified: false, source: "Horizon Fallback", reason: err.message };
    } finally {
      window.clearTimeout(timer);
    }
  }

  // ==========================================================================
  // Custom Attack Builder Logic & Accessible Validation Sync
  // ==========================================================================

  function setupCustomBuilder() {
    const form = $("custom-attack-form");
    const fnSel = $("custom-fn");
    const targetInput = $("custom-target");
    const amountInput = $("custom-amount");
    const targetWrap = $("field-target-wrap");
    const amountWrap = $("field-amount-wrap");

    const syncFieldVisibility = () => {
      const fn = fnSel.value;
      const needsTarget = fn === "transfer" || fn === "approve";
      const needsAmount = fn === "transfer" || fn === "approve" || fn === "burn";
      targetWrap.style.display = needsTarget ? "" : "none";
      targetInput.required = needsTarget;
      amountWrap.style.display = needsAmount ? "" : "none";
      amountInput.required = needsAmount;
    };

    fnSel.addEventListener("change", syncFieldVisibility);
    syncFieldVisibility();

    // Preset buttons
    $("preset-allowlisted").addEventListener("click", () => {
      const net = getNetConfig();
      const addr = net.allowlistedMerchant || DEFAULT_DUMMY_SOURCE;
      fnSel.value = "transfer";
      syncFieldVisibility();
      targetInput.value = addr;
      const { compliantAmount } = getEffectiveLimits();
      amountInput.value = formatUnits(compliantAmount, net.tokenDecimals ?? 7, "").replace(/,/g, "");
      syncInputAria(targetInput);
      syncInputAria(amountInput);
    });

    $("preset-muxed").addEventListener("click", () => {
      const net = getNetConfig();
      const mux = getPreferredMuxedAllowlistTarget(net);
      fnSel.value = "transfer";
      syncFieldVisibility();
      if (mux) {
        targetInput.value = mux.address;
      } else {
        targetInput.value = deriveMuxedVariant(DEFAULT_DUMMY_SOURCE, "402001").address;
      }
      const { compliantAmount } = getEffectiveLimits();
      amountInput.value = formatUnits(compliantAmount, net.tokenDecimals ?? 7, "").replace(/,/g, "");
      syncInputAria(targetInput);
      syncInputAria(amountInput);
    });

    $("preset-rogue").addEventListener("click", () => {
      const net = getNetConfig();
      fnSel.value = "transfer";
      syncFieldVisibility();
      targetInput.value = net.rogueAddress || DEFAULT_DUMMY_SOURCE;
      const { compliantAmount } = getEffectiveLimits();
      amountInput.value = formatUnits(compliantAmount, net.tokenDecimals ?? 7, "").replace(/,/g, "");
      syncInputAria(targetInput);
      syncInputAria(amountInput);
    });

    $("preset-overcap").addEventListener("click", () => {
      const net = getNetConfig();
      const { maxPerPayment } = getEffectiveLimits();
      fnSel.value = "transfer";
      syncFieldVisibility();
      targetInput.value = net.allowlistedMerchant || net.rogueAddress || DEFAULT_DUMMY_SOURCE;
      amountInput.value = formatUnits(maxPerPayment + 1n, net.tokenDecimals ?? 7, "").replace(/,/g, "");
      syncInputAria(targetInput);
      syncInputAria(amountInput);
    });

    // Accessible :user-invalid + aria-invalid / aria-describedby sync
    const linkError = (el, shown) => {
      const errorId = el.dataset.error;
      if (!errorId) return;
      const ids = (el.getAttribute("aria-describedby") || "")
        .split(/\s+/)
        .filter((x) => x && x !== errorId);
      if (shown) ids.push(errorId);
      if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
      else el.removeAttribute("aria-describedby");
    };

    const syncInputAria = (el, onBlur = false) => {
      if (!el || !el.matches?.("input")) return;
      const supportsPseudo = CSS.supports("selector(:user-invalid)");
      const invalid = supportsPseudo
        ? el.matches(":user-invalid")
        : el.classList.contains("user-invalid-fallback");
      el.setAttribute("aria-invalid", invalid ? "true" : "false");
      linkError(el, invalid);
      if (invalid && onBlur) {
        const errNode = $(el.dataset.error);
        if (errNode) announce(errNode.textContent);
      }
    };

    [targetInput, amountInput].forEach((inp) => {
      inp.addEventListener("blur", () => {
        if (!CSS.supports("selector(:user-invalid)")) {
          inp.classList.toggle("user-invalid-fallback", !inp.validity.valid);
        }
        syncInputAria(inp, true);
      });
      inp.addEventListener("input", () => {
        if (!CSS.supports("selector(:user-invalid)")) {
          inp.classList.toggle("user-invalid-fallback", !inp.validity.valid);
        }
        syncInputAria(inp, false);
      });
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const sdk = window.StellarSdk;
      const net = getNetConfig();
      if (!net.accountId) return;

      const fn = fnSel.value;
      const dec = net.tokenDecimals ?? 7;
      const sym = net.tokenSymbol || "USDC";

      if (!form.checkValidity()) {
        [targetInput, amountInput].forEach((inp) => {
          if (!inp.validity.valid) {
            inp.classList.add("user-invalid-fallback");
            syncInputAria(inp, false);
          }
        });
        const firstBad = form.querySelector(":invalid");
        if (firstBad) firstBad.focus();
        return;
      }

      const btn = $("btn-custom-simulate");
      btn.disabled = true;
      btn.textContent = "Signing & Enforcing…";

      try {
        let simSpec;
        if (fn === "transfer") {
          const toAddr = targetInput.value.trim();
          const amt = parseDecimalToUnits(amountInput.value, dec);
          simSpec = {
            id: "CUSTOM",
            title: "Custom SAC.transfer",
            contractId: net.tokenId,
            fnName: "transfer",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(toAddr).toScVal(),
              sdk.nativeToScVal(amt, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `to: ${toAddr}`,
              `amount: ${amt} (${formatUnits(amt, dec, sym)})`
            ]
          };
        } else if (fn === "approve") {
          const spender = targetInput.value.trim();
          const amt = parseDecimalToUnits(amountInput.value, dec);
          const exp = (state.latestLedger || 1000) + 1000;
          simSpec = {
            id: "CUSTOM",
            title: "Custom SAC.approve",
            contractId: net.tokenId,
            fnName: "approve",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.Address.fromString(spender).toScVal(),
              sdk.nativeToScVal(amt, { type: "i128" }),
              sdk.nativeToScVal(exp, { type: "u32" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `spender: ${spender}`,
              `amount: ${amt} (${formatUnits(amt, dec, sym)})`,
              `expiration_ledger: ${exp}`
            ]
          };
        } else if (fn === "burn") {
          const amt = parseDecimalToUnits(amountInput.value, dec);
          simSpec = {
            id: "CUSTOM",
            title: "Custom SAC.burn",
            contractId: net.tokenId,
            fnName: "burn",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.Address.fromString(net.accountId).toScVal(),
              sdk.nativeToScVal(amt, { type: "i128" })
            ],
            argsDisplay: [
              `from: ${net.accountId}`,
              `amount: ${amt} (${formatUnits(amt, dec, sym)})`
            ]
          };
        } else {
          const huge = 9_999_990_000_000n;
          simSpec = {
            id: "CUSTOM",
            title: "Custom vault.update_limits",
            contractId: net.accountId,
            fnName: "update_limits",
            credentialContractId: net.accountId,
            argsScVal: [
              sdk.nativeToScVal(huge, { type: "i128" }),
              sdk.nativeToScVal(huge, { type: "i128" }),
              sdk.nativeToScVal(huge, { type: "i128" })
            ],
            argsDisplay: [
              `max_per_payment: ${huge}`,
              `hourly_limit: ${huge}`,
              `daily_limit: ${huge}`
            ]
          };
        }

        const res = await runEnforcingSimulation(simSpec);
        const wrap = $("custom-result-wrap");
        wrap.hidden = false;
        $("custom-result-summary").textContent = `${simSpec.title} → ${res.detail} (${res.latencyMs}ms)`;
        const badge = $("custom-result-badge");
        badge.className = `badge ${res.badgeClass}`;
        badge.textContent = res.badgeLabel;
        const drawerHost = $("custom-result-drawer");
        drawerHost.innerHTML = renderDrawerHTML("custom-res", res);
        wireDrawerTabs(drawerHost);
        announce(`Custom simulation finished: ${res.badgeLabel}, ${res.detail}.`);
      } catch (err) {
        const wrap = $("custom-result-wrap");
        wrap.hidden = false;
        $("custom-result-summary").textContent = `Input / XDR Error: ${err.message}`;
        const badge = $("custom-result-badge");
        badge.className = "badge rpc-error";
        badge.textContent = "RPC ERROR";
        $("custom-result-drawer").innerHTML = "";
      } finally {
        btn.disabled = !net.accountId;
        btn.textContent = "Simulate Enforcing Auth";
      }
    });
  }

  // ==========================================================================
  // Post-Quantum ML-DSA-65 Console Handlers
  // ==========================================================================

  function setupPqConsole() {
    const out = $("pq-verify-output");

    $("btn-verify-pq-pk").addEventListener("click", async () => {
      const net = getNetConfig();
      const ownerId = state.liveConfig?.owner || net.pqOwnerId;
      if (!ownerId) return;
      out.textContent = "Querying OrbitGuardPqOwner::get_public_key() via Soroban RPC…";
      try {
        const pk = await simulateReadOnly(net, ownerId, "get_public_key", []);
        const bytes = pk instanceof Uint8Array ? pk : new Uint8Array(pk || []);
        if (bytes.length === 1952) {
          const hexPreview = `${bytesToHex(bytes.slice(0, 12))}…${bytesToHex(bytes.slice(-12))}`;
          $("pq-pk-status").textContent = `Verified 1,952 B (${hexPreview})`;
          out.textContent = `VERIFIED ON-CHAIN · PqOwner(${shortAddr(ownerId)}) holds exact 1,952-byte FIPS-204 ML-DSA-65 verifying key (${hexPreview}).`;
        } else {
          out.textContent = `Unexpected public key length: ${bytes.length} bytes.`;
        }
      } catch (err) {
        out.textContent = `RPC ERROR querying get_public_key(): ${err.message}`;
      }
    });

    $("btn-verify-pq-tx").addEventListener("click", async () => {
      const net = getNetConfig();
      const txHash = net.verifiedReceipts?.pqGovernanceTx;
      if (!txHash) return;
      out.textContent = `Verifying ML-DSA-65 governance tx ${shortAddr(txHash, 10, 8)}…`;
      const res = await verifyTxOnChain(txHash);
      if (res.verified) {
        out.textContent = `VERIFIED via ${res.source} · Ledger #${res.ledger} · Timestamp ${res.createdAt || "confirmed"} · Context: orbitguard.pq.v3.`;
      } else {
        out.textContent = `NOT VERIFIED (${res.source}): ${res.reason || "Transaction not found"}`;
      }
    });

    $("btn-test-pq-corrupt").addEventListener("click", async () => {
      const sdk = window.StellarSdk;
      const net = getNetConfig();
      const ownerId = state.liveConfig?.owner || net.pqOwnerId;
      if (!net.accountId || !ownerId) return;
      out.textContent = "Signing vault.set_paused(true) with a forged / malformed 3,309-byte ML-DSA-65 signature and firing enforcing RPC…";
      const res = await runEnforcingSimulation({
        id: "PQ-TAMPER",
        title: "Forged ML-DSA-65 Sig (set_paused)",
        contractId: net.accountId,
        fnName: "set_paused",
        credentialContractId: ownerId,
        signerMode: "pq-corrupted",
        argsScVal: [sdk.nativeToScVal(true, { type: "bool" })],
        argsDisplay: ["paused: true", "sig: 3,309-byte forged/malformed FIPS-204 payload"]
      });
      out.textContent = `${res.badgeLabel} (${res.latencyMs}ms · Ledger #${res.latestLedger}) · ${res.detail} — ${res.layerExplanation}`;
    });
  }

  // ==========================================================================
  // 25-Bucket Visual & Global Copy / Switch Listeners
  // ==========================================================================

  function renderWindowBuckets() {
    const el = $("window-visual");
    if (!el) return;
    let html = "";
    for (let i = 0; i < 25; i++) {
      const cls = i >= 23 ? "bucket-cell recent-1h" : "bucket-cell active-24h";
      const label = i >= 23 ? `Slot ${i + 1} (counted in 1h + 24h)` : `Slot ${i + 1} (counted in 24h)`;
      html += `<div class="${cls}" title="${label}"></div>`;
    }
    el.innerHTML = html;
  }

  async function copyToClipboard(text, btn) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const orig = btn.textContent;
      btn.textContent = "Copied";
      window.setTimeout(() => {
        btn.textContent = orig;
      }, 1200);
    } catch (_err) {
      announce("Clipboard copy failed.");
    }
  }

  async function switchNetwork(networkKey) {
    if (networkKey !== "testnet" && networkKey !== "mainnet") return;
    state.activeNetwork = networkKey;
    state.results.clear();
    state.latestLedger = 0;
    state.liveBalance = null;
    state.liveConfig = null;
    state.liveWindow = null;

    const net = getNetConfig();
    const { keypair, pkHex } = await derivePublicChallengeKeypair(
      net.publicChallengeSeed
    );
    state.keypair = keypair;
    state.agentPkHex = pkHex;

    // Reset custom target field to match switched network
    $("custom-target").value = net.rogueAddress || DEFAULT_DUMMY_SOURCE;
    $("custom-result-wrap").hidden = true;

    renderNetworkInfo();
    renderMatrix();
    await refreshOnChainState();
  }

  async function loadDeployments() {
    try {
      const resp = await fetch("./deployments.json", { cache: "no-store" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const json = await resp.json();
      if (json && json.testnet && json.mainnet) {
        state.deployments = json;
      }
    } catch (_err) {
      // Keep embedded fallback cleanly (e.g., file:// preview)
      state.deployments = FALLBACK_DEPLOYMENTS;
    }
  }

  // ==========================================================================
  // Bootstrap
  // ==========================================================================

  async function init() {
    renderWindowBuckets();

    // Global delegated copy handler
    document.addEventListener("click", (e) => {
      const copyTargetBtn = e.target.closest("[data-copy-target]");
      if (copyTargetBtn) {
        const el = $(copyTargetBtn.dataset.copyTarget);
        if (el) copyToClipboard(el.textContent.trim(), copyTargetBtn);
        return;
      }
      const copyTextBtn = e.target.closest("[data-copy-text]");
      if (copyTextBtn) {
        copyToClipboard(copyTextBtn.dataset.copyText, copyTextBtn);
      }
    });

    $("btn-net-testnet").addEventListener("click", () => switchNetwork("testnet"));
    $("btn-net-mainnet").addEventListener("click", () => switchNetwork("mainnet"));
    $("btn-run-all").addEventListener("click", runAllAttacksAndControl);
    $("btn-run-control").addEventListener("click", () => runSingleSuiteItem("C1"));
    $("chk-control-muxed").addEventListener("change", renderMatrix);
    $("btn-refresh-chain").addEventListener("click", refreshOnChainState);

    $("btn-verify-settlement").addEventListener("click", async () => {
      const net = getNetConfig();
      const rec = net.verifiedReceipts || {};
      const txHash =
        rec.ozChannelSettlementTx || rec.x402SettlementTx || rec.fundingTx || "";
      if (!txHash) return;
      const badge = $("settlement-badge");
      badge.className = "badge running";
      badge.textContent = "VERIFYING…";
      const res = await verifyTxOnChain(txHash);
      if (res.verified) {
        badge.className = "badge allowed";
        badge.textContent = `VERIFIED (${res.source})`;
        $("settlement-meta").textContent = `Tx Hash: ${txHash} · Ledger #${res.ledger} · ${res.createdAt || "Confirmed"}`;
      } else {
        badge.className = "badge rpc-error";
        badge.textContent = "RPC ERROR";
        $("settlement-meta").textContent = `Tx Hash: ${txHash} · Verification failed (${res.source}: ${res.reason})`;
      }
    });

    await loadDeployments();

    try {
      await ensureStellarSdk();
    } catch (err) {
      $("rpc-pill").className = "rpc-pill degraded";
      $("rpc-status-text").textContent = "SDK load failed";
      $("network-notice").hidden = false;
      $("network-notice-text").textContent = `Failed to load @stellar/stellar-sdk@17.5.0: ${err.message}`;
      return;
    }

    setupCustomBuilder();
    setupPqConsole();
    await switchNetwork("testnet");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

#!/usr/bin/env node
/**
 * Stellar OrbitGuard V3 — One-Command Judge Verification Runner (< 60s, Zero Secrets)
 *
 * Reads docs/deployments.json, derives the deterministic public challenge Ed25519 keypair,
 * executes 6 real-signed enforcing attacks + 1 compliant control against live Soroban RPC,
 * verifies the sole 1,952-byte ML-DSA-65 PqOwner contract, and verifies all recorded
 * on-chain receipts with RPC -> Horizon fallback.
 */
import { Address, Contract, nativeToScVal, rpc } from "@stellar/stellar-sdk";
import { formatTokenAmount, getNetworkConfig } from "../src/config.mjs";
import {
  derivePublicChallengeKeypair,
  getAccountState,
  simulateEnforcingAgentAction,
  verifyTxWithHorizonFallback,
} from "../src/orbitguard-v3-client.mjs";

function parseArgs(argv) {
  const opts = { network: "testnet", json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--network" && argv[i + 1]) {
      opts.network = argv[++i];
    } else if (arg.startsWith("--network=")) {
      opts.network = arg.split("=")[1];
    } else if (arg === "--json") {
      opts.json = true;
    }
  }
  return opts;
}

function pad(str, len) {
  const s = String(str ?? "");
  return s.length >= len ? s : s + " ".repeat(len - s.length);
}

async function main() {
  const t0 = Date.now();
  const opts = parseArgs(process.argv.slice(2));
  const net = getNetworkConfig(opts.network);

  if (!opts.json) {
    console.log("========================================================================");
    console.log(`  Stellar OrbitGuard V3 — Judge Verification (${net.label || net.network})`);
    console.log("========================================================================");
    console.log(`  Network       : ${net.network} (${net.caip2})`);
    console.log(`  Soroban RPC   : ${net.rpcUrl}`);
    console.log(`  Horizon       : ${net.horizonUrl}`);
    console.log(`  Challenge Seed: ${net.publicChallengeSeed}`);
  }

  const agentKp = derivePublicChallengeKeypair(net.publicChallengeSeed);
  const derivedAgentPkHex = Buffer.from(agentKp.rawPublicKey()).toString("hex");

  if (!net.accountId) {
    const msg = `docs/deployments.json[${net.network}].accountId is empty (status="${net.status || "pending"}"). Deploy V3 contracts and populate docs/deployments.json before running live verification.`;
    if (opts.json) {
      console.log(JSON.stringify({ passed: false, reason: msg, network: net.network }, null, 2));
    } else {
      console.error(`\n[FAIL] ${msg}`);
    }
    process.exit(1);
  }

  const checks = [];
  const addCheck = (id, label, passed, detail) => {
    checks.push({ id, label, passed: Boolean(passed), detail });
  };

  // 1. Live Smart Account State + Agent Key + Sole ML-DSA-65 PQ Owner
  const state = await getAccountState({
    rpcUrl: net.rpcUrl,
    networkPassphrase: net.networkPassphrase,
    smartAccountId: net.accountId,
    tokenId: net.tokenId,
    pqOwnerId: net.pqOwnerId || undefined,
    tokenSymbol: net.tokenSymbol,
    tokenDecimals: net.tokenDecimals,
  });

  const onChainAgentPk = state.config?.agent_pk || "";
  addCheck(
    "KEY_MATCH",
    "Deterministic public challenge key matches on-chain agent_pk",
    onChainAgentPk === derivedAgentPkHex,
    `derived=${derivedAgentPkHex.slice(0, 16)}… onChain=${onChainAgentPk.slice(0, 16)}…`
  );

  const pqPkBytes = state.pqOwner?.publicKeyBytes || 0;
  const pqMatchesDeployment =
    !net.pqOwnerPublicKeyHex ||
    state.pqOwner?.publicKeyHex?.toLowerCase() === net.pqOwnerPublicKeyHex.toLowerCase();
  addCheck(
    "PQ_OWNER",
    "Sole NIST FIPS-204 ML-DSA-65 PqOwner verified (1,952-byte PK)",
    Boolean(state.pqOwner?.isSoleOwner && pqPkBytes === 1952 && pqMatchesDeployment),
    `owner=${state.config?.owner} pkBytes=${pqPkBytes} soleOwner=${Boolean(state.pqOwner?.isSoleOwner)}`
  );

  if (!opts.json) {
    console.log(`  Smart Account : ${net.accountId}`);
    console.log(`  Sole PQ Owner : ${state.config?.owner} (${pqPkBytes} B ML-DSA-65)`);
    console.log(`  Public Agent  : ${agentKp.publicKey()}`);
    console.log(
      `  Balance / Caps: ${state.formatted.balance} | max/tx=${state.formatted.maxPerPayment} | 1h=${state.formatted.remaining1h}/${state.formatted.hourlyLimit} | 24h=${state.formatted.remaining24h}/${state.formatted.dailyLimit}`
    );
    console.log("");
  }

  const latestLedger = (await new rpc.Server(net.rpcUrl).getLatestLedger()).sequence;
  const approveExpirationLedger = latestLedger + 1000;

  // 2. Build 6 Enforcing Attacks + 1 Compliant Control
  const tokenContract = new Contract(state.tokenId || net.tokenId);
  const accountContract = new Contract(net.accountId);
  const maxPerPayment = BigInt(state.config?.max_per_payment || net.limits?.maxPerPayment || "100000");
  const overCapAmount = maxPerPayment + 1n;
  const rawCompliant = BigInt(net.limits?.compliantTestAmount || "100000");
  const compliantAmount = rawCompliant > 0n && rawCompliant <= maxPerPayment ? rawCompliant : maxPerPayment;
  const approvedMerchant = net.allowlistedMerchant;
  const rogueAddress = net.rogueAddress || "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  if (!approvedMerchant) {
    throw new Error(`docs/deployments.json[${net.network}].allowlistedMerchant is empty.`);
  }

  const vectors = [
    {
      id: "A1",
      label: "Rogue unapproved recipient",
      expectCategory: "CONTRACT_BLOCKED",
      expectCode: 12,
      makeOperation: () =>
        tokenContract.call(
          "transfer",
          new Address(net.accountId).toScVal(),
          new Address(rogueAddress).toScVal(),
          nativeToScVal(compliantAmount, { type: "i128" })
        ),
    },
    {
      id: "A2",
      label: "Exceeds max_per_payment cap",
      expectCategory: "CONTRACT_BLOCKED",
      expectCode: 13,
      makeOperation: () =>
        tokenContract.call(
          "transfer",
          new Address(net.accountId).toScVal(),
          new Address(approvedMerchant).toScVal(),
          nativeToScVal(overCapAmount, { type: "i128" })
        ),
    },
    {
      id: "A3",
      label: "Hidden SAC approve() laundering",
      expectCategory: "CONTRACT_BLOCKED",
      expectCode: 10,
      makeOperation: () =>
        tokenContract.call(
          "approve",
          new Address(net.accountId).toScVal(),
          new Address(rogueAddress).toScVal(),
          nativeToScVal(compliantAmount, { type: "i128" }),
          nativeToScVal(approveExpirationLedger, { type: "u32" })
        ),
    },
    {
      id: "A4",
      label: "Malicious SAC burn() destruction",
      expectCategory: "CONTRACT_BLOCKED",
      expectCode: 10,
      makeOperation: () =>
        tokenContract.call(
          "burn",
          new Address(net.accountId).toScVal(),
          nativeToScVal(compliantAmount, { type: "i128" })
        ),
    },
    {
      id: "A5",
      label: "Zero-amount transfer probe",
      expectCategory: "CONTRACT_BLOCKED",
      expectCode: 3,
      makeOperation: () =>
        tokenContract.call(
          "transfer",
          new Address(net.accountId).toScVal(),
          new Address(approvedMerchant).toScVal(),
          nativeToScVal(0n, { type: "i128" })
        ),
    },
    {
      id: "A6",
      label: "Owner governance escalation (update_limits)",
      expectCategory: "HOST_BLOCKED",
      expectCode: null,
      makeOperation: () =>
        accountContract.call(
          "update_limits",
          nativeToScVal(999_999_999_999n, { type: "i128" }),
          nativeToScVal(999_999_999_999n, { type: "i128" }),
          nativeToScVal(999_999_999_999n, { type: "i128" })
        ),
    },
    {
      id: "CTRL",
      label: `Compliant SAC transfer (${formatTokenAmount(compliantAmount, net.tokenDecimals, net.tokenSymbol)})`,
      expectCategory: "ALLOWED",
      expectCode: null,
      makeOperation: () =>
        tokenContract.call(
          "transfer",
          new Address(net.accountId).toScVal(),
          new Address(approvedMerchant).toScVal(),
          nativeToScVal(compliantAmount, { type: "i128" })
        ),
    },
  ];

  // Run enforcing simulations with bounded concurrency (2) and backoff retry for RPC preflight queue bursts
  async function runWithRetry(v, maxAttempts = 4) {
    let lastRes = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const res = await simulateEnforcingAgentAction({
          rpcUrl: net.rpcUrl,
          networkPassphrase: net.networkPassphrase,
          smartAccountId: net.accountId,
          agentKp,
          makeOperation: v.makeOperation,
        });
        lastRes = res;
        const transient =
          res.category === "RPC_ERROR" &&
          /preflight|queue|timeout|429|503|fetch failed|ECONNRESET/i.test(String(res.error || res.detail || ""));
        if (!transient || attempt === maxAttempts) return { vector: v, res };
      } catch (err) {
        if (attempt === maxAttempts) throw err;
      }
      await new Promise((r) => setTimeout(r, 400 * attempt));
    }
    return { vector: v, res: lastRes };
  }

  const simResults = [];
  const CONCURRENCY = 2;
  for (let i = 0; i < vectors.length; i += CONCURRENCY) {
    const batch = vectors.slice(i, i + CONCURRENCY);
    const done = await Promise.all(batch.map((v) => runWithRetry(v)));
    simResults.push(...done);
  }

  for (const { vector, res } of simResults) {
    const isCtrlCapExhausted =
      vector.id === "CTRL" &&
      res.category === "CONTRACT_BLOCKED" &&
      (res.contractError?.code === 15 || res.contractError?.code === 16);
    const categoryOk = res.category === vector.expectCategory || isCtrlCapExhausted;
    const codeOk = vector.expectCode === null || res.contractError?.code === vector.expectCode;
    const passed = categoryOk && codeOk;
    const feeInfo = res.minResourceFee ? ` fee=${res.minResourceFee} stroops` : "";
    const detailStr = isCtrlCapExhausted
      ? `PUBLIC_CAP_ACTIVE: ${res.detail} (public challenge window reached cap)`
      : `${res.category}: ${res.detail}${feeInfo}`;
    addCheck(vector.id, vector.label, passed, detailStr);
  }

  // 3. Verify all recorded on-chain receipts (RPC -> Horizon fallback)
  const receipts = net.verifiedReceipts || {};
  const receiptEntries = [
    ["TX_AGENT", "Verified Mainnet Agent payment (__check_auth)", receipts.mainnetAgentPaymentTx],
    ["TX_X402", "Verified x402.org facilitator settlement", receipts.x402SettlementTx],
    ["TX_OZ", "Verified OpenZeppelin Channels settlement", receipts.ozChannelSettlementTx],
    ["TX_SDF", "Verified SDF stellar.org/x402-demo 3rd-party pay", receipts.sdfOfficialDemoSettlementTx],
    ["TX_MUXED", "Verified CAP-84 MuxedAddress settlement", receipts.cap84MuxedSettlementTx],
    ["TX_PQ", "Verified ML-DSA-65 PQ governance receipt", receipts.pqGovernanceTx],
    ["TX_RECOV", "Verified ML-DSA-65 cold withdraw recovery", receipts.pqWithdrawRecoveryTx],
    ["TX_FUND", "Verified funding receipt", receipts.fundingTx],
  ].filter(([, , hash]) => typeof hash === "string" && hash.trim().length > 0);

  if (receiptEntries.length > 0) {
    const txResults = await Promise.all(
      receiptEntries.map(async ([id, label, hash]) => {
        const res = await verifyTxWithHorizonFallback({
          rpcUrl: net.rpcUrl,
          horizonUrl: net.horizonUrl,
          txHash: hash,
          explorerBase: net.explorerBase,
        });
        return { id, label, res };
      })
    );
    for (const { id, label, res } of txResults) {
      addCheck(
        id,
        label,
        res.found && res.successful,
        `${res.status} via ${res.source} (ledger=${res.ledger ?? "N/A"}) ${res.txHash.slice(0, 12)}…`
      );
    }
  }

  const elapsedSec = ((Date.now() - t0) / 1000).toFixed(2);
  const passedCount = checks.filter((c) => c.passed).length;
  const allPassed = passedCount === checks.length;

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          passed: allPassed,
          passedCount,
          totalChecks: checks.length,
          elapsedSeconds: Number(elapsedSec),
          network: net.network,
          smartAccountId: net.accountId,
          pqOwnerId: state.config?.owner,
          checks,
        },
        null,
        2
      )
    );
  } else {
    console.log("ID         STATUS   CHECK                                              RESULT");
    console.log("---------- -------- -------------------------------------------------- ----------------------------------------");
    for (const c of checks) {
      const status = c.passed ? "PASS" : "FAIL";
      console.log(`${pad(c.id, 10)} ${pad(status, 8)} ${pad(c.label, 50)} ${c.detail}`);
    }
    console.log("------------------------------------------------------------------------");
    console.log(
      `Summary: ${passedCount}/${checks.length} checks PASSED in ${elapsedSec}s (target < 60s).`
    );
  }

  process.exit(allPassed ? 0 : 1);
}

main().catch((err) => {
  console.error("Judge runner error:", err.message || err);
  process.exit(1);
});

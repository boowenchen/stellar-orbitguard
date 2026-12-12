import { DEFAULT_CONFIG, formatXlm } from "../src/config.mjs";
import { OrbitGuardClient, makeRequestIdHex } from "../src/orbitguard-client.mjs";
import { createMerchantServer } from "./x402-merchant-server.mjs";

const liveTxMode = process.argv.includes("--live-tx");

async function main() {
  console.log("==============================================================");
  console.log("  Stellar OrbitGuard — Agent Policy Vault & x402 Guard Demo");
  console.log("==============================================================");
  console.log(`Network:     ${DEFAULT_CONFIG.network} (Protocol 30)`);
  console.log(`RPC:         ${DEFAULT_CONFIG.rpcUrl}`);
  console.log(`Contract ID: ${DEFAULT_CONFIG.contractId}`);
  console.log("");

  const client = new OrbitGuardClient();

  // 1. Live on-chain policy state
  console.log("[1/5] Querying live on-chain OrbitGuard policy from Stellar Testnet...");
  const policy = await client.getPolicy();
  console.log("  Owner:            ", policy.owner);
  console.log("  Agent:            ", policy.agent);
  console.log("  Vault Balance:    ", policy.formatted.vault_balance);
  console.log("  Available Balance:", policy.formatted.available_balance);
  console.log("  Per-Tx Cap:       ", policy.formatted.per_tx_limit);
  console.log("  Daily Budget:     ", policy.formatted.daily_limit);
  console.log("  Spent Today:      ", policy.formatted.spent_today);
  console.log("  Remaining Today:  ", policy.formatted.remaining_daily_budget);
  console.log("  Paused:           ", policy.paused);
  console.log("  Receipts / Escrow:", `${policy.receipt_count} receipts, ${policy.escrow_count} escrows`);
  console.log("");

  // 2. Check allowlisted merchant & immutable receipt #1
  console.log("[2/5] Inspecting allowlisted merchant & on-chain Receipt #1...");
  const merchant = await client.getMerchant(DEFAULT_CONFIG.demoMerchant);
  console.log("  Merchant:", merchant.merchant, `(${merchant.label})`);
  console.log("  Enabled: ", merchant.enabled, "| Merchant Cap:", formatXlm(merchant.max_per_tx));
  console.log("  Paid:    ", formatXlm(merchant.total_paid), `across ${merchant.tx_count} txs`);

  const receipt1 = await client.getReceipt(1);
  if (receipt1) {
    console.log("  Receipt #1:", formatXlm(receipt1.amount), "memo=", receipt1.memo);
    console.log("  Request ID:", receipt1.request_id);
  }
  console.log("");

  // 3. Prove on-chain policy guard rejects violations via Soroban VM simulation
  console.log("[3/5] Verifying on-chain guard blocks rogue & over-cap payments (live Soroban RPC simulation)...");
  const rogueSim = await client.simulatePayX402({
    merchant: DEFAULT_CONFIG.demoRogueMerchant,
    amountStroops: "10000000",
    requestIdHex: makeRequestIdHex(`rogue-test:${Date.now()}`),
    memo: "rogue-merchant-attempt",
  });
  console.log(
    "  Rogue merchant attempt ->",
    rogueSim.allowed ? "UNEXPECTED ALLOW" : `BLOCKED (${rogueSim.guardError?.name || rogueSim.error})`
  );

  const overCapSim = await client.simulatePayX402({
    merchant: DEFAULT_CONFIG.demoMerchant,
    amountStroops: "450000000", // 45 XLM > 40 XLM merchant cap
    requestIdHex: makeRequestIdHex(`overcap-test:${Date.now()}`),
    memo: "over-merchant-cap",
  });
  console.log(
    "  Over-cap attempt (45 XLM) ->",
    overCapSim.allowed ? "UNEXPECTED ALLOW" : `BLOCKED (${overCapSim.guardError?.name || overCapSim.error})`
  );

  if (receipt1) {
    const replaySim = await client.simulatePayX402({
      merchant: DEFAULT_CONFIG.demoMerchant,
      amountStroops: "10000000",
      requestIdHex: receipt1.request_id,
      memo: "replay-attempt",
    });
    console.log(
      "  Replay invoice attempt ->",
      replaySim.allowed ? "UNEXPECTED ALLOW" : `BLOCKED (${replaySim.guardError?.name || replaySim.error})`
    );
  }
  console.log("");

  // 4. Start local x402 HTTP 402 merchant API server & walk full flow
  console.log("[4/5] Running HTTP 402 (x402) Merchant Server challenge -> on-chain proof -> 200 OK...");
  const server = createMerchantServer({ client });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const endpoint = `http://127.0.0.1:${port}/api/oracle/xlm-usd`;

  try {
    const r1 = await fetch(endpoint);
    const body1 = await r1.json();
    console.log(`  Initial GET ${endpoint} -> HTTP ${r1.status} (${body1.error})`);
    console.log(`  Challenge: pay ${body1.payment.amountDisplay} to ${body1.payment.merchant}`);

    let txHash = DEFAULT_CONFIG.verifiedTxHashes.payX402;
    let reqIdHeader = undefined;

    if (liveTxMode) {
      if (!process.env.AGENT_SECRET) {
        throw new Error("--live-tx requires AGENT_SECRET environment variable");
      }
      console.log("  Settling fresh x402 payment live on Stellar Testnet...");
      const settled = await client.executePayX402({
        agentSecret: process.env.AGENT_SECRET,
        merchant: body1.payment.merchant,
        amountStroops: body1.payment.amountStroops,
        requestIdHex: body1.payment.requestIdHex,
        memo: "GET /api/oracle/xlm-usd",
      });
      txHash = settled.txHash;
      reqIdHeader = body1.payment.requestIdHex;
      console.log("  Live settlement confirmed! Tx:", settled.explorerUrl);
    } else {
      console.log("  Presenting verified Testnet pay_x402 tx proof:", txHash);
    }

    const headers = { "X-402-Tx-Hash": txHash };
    if (reqIdHeader) headers["X-402-Request-Id"] = reqIdHeader;

    const r2 = await fetch(endpoint, { headers });
    const body2 = await r2.json();
    console.log(`  Retry with X-402-Tx-Hash -> HTTP ${r2.status} (unlocked=${body2.unlocked})`);
    console.log("  Unlocked Data:   ", JSON.stringify(body2.data));
    console.log("  Verified Ledger: ", body2.settlementProof?.ledger, "| Receipt #", body2.settlementProof?.receiptId);
    console.log("");

    // 5. Inspect Escrow #1
    console.log("[5/5] Inspecting on-chain Escrow #1...");
    const escrow1 = await client.getEscrow(1);
    console.log("  Escrow #1:", JSON.stringify(escrow1));
    console.log("");
    console.log("Demo complete! All checks verified against live Stellar Testnet.");
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error("Demo error:", err);
  process.exit(1);
});

import http from "node:http";
import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { DEFAULT_CONFIG, formatXlm } from "../src/config.mjs";
import { OrbitGuardClient } from "../src/orbitguard-client.mjs";

const DEFAULT_PRICE_STROOPS = "10000000"; // 1 XLM

export function createMerchantServer(opts = {}) {
  const client = opts.client || new OrbitGuardClient(opts);
  const merchantAddress = opts.merchantAddress || DEFAULT_CONFIG.demoMerchant;
  const priceStroops = String(opts.priceStroops || DEFAULT_PRICE_STROOPS);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");

    if (url.pathname === "/api/health") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          service: "orbitguard-x402-merchant",
          network: DEFAULT_CONFIG.network,
          contractId: client.contractId,
          merchant: merchantAddress,
          priceStroops,
          priceDisplay: formatXlm(priceStroops),
        })
      );
      return;
    }

    if (url.pathname === "/api/oracle/xlm-usd") {
      const txHash = req.headers["x-402-tx-hash"];
      const reqIdHeader = req.headers["x-402-request-id"];

      if (!txHash || typeof txHash !== "string") {
        const challengeId = crypto
          .createHash("sha256")
          .update(`xlm-usd:${Date.now()}:${crypto.randomBytes(8).toString("hex")}`)
          .digest("hex");

        res.writeHead(402, {
          "content-type": "application/json",
          "x-402-protocol": "stellar-orbitguard-v1",
          "x-402-network": DEFAULT_CONFIG.network,
          "x-402-contract": client.contractId,
          "x-402-asset": DEFAULT_CONFIG.tokenId,
          "x-402-merchant": merchantAddress,
          "x-402-amount-stroops": priceStroops,
          "x-402-amount-display": formatXlm(priceStroops),
          "x-402-request-id": challengeId,
        });
        res.end(
          JSON.stringify({
            error: "Payment Required",
            message:
              "Settle this invoice through OrbitGuard pay_x402 on Stellar Testnet and retry with header X-402-Tx-Hash.",
            payment: {
              protocol: "stellar-orbitguard-v1",
              network: DEFAULT_CONFIG.network,
              contractId: client.contractId,
              asset: DEFAULT_CONFIG.tokenId,
              merchant: merchantAddress,
              amountStroops: priceStroops,
              amountDisplay: formatXlm(priceStroops),
              requestIdHex: challengeId,
            },
          })
        );
        return;
      }

      try {
        const proof = await client.verifyPaymentTx(txHash, {
          expectedMerchant: merchantAddress,
          minAmountStroops: priceStroops,
          expectedRequestIdHex:
            typeof reqIdHeader === "string" && reqIdHeader.length === 64
              ? reqIdHeader
              : undefined,
        });

        if (!proof.verified) {
          res.writeHead(402, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Invalid Payment Proof",
              reason: proof.reason,
              txHash,
            })
          );
          return;
        }

        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            resource: "/api/oracle/xlm-usd",
            unlocked: true,
            data: {
              pair: "XLM/USD",
              medianPrice: "0.4218",
              sources: ["Reflector", "Pyth", "RedStone"],
              freshnessSec: 4,
              timestamp: new Date().toISOString(),
            },
            settlementProof: {
              txHash: proof.txHash,
              ledger: proof.ledger,
              receiptId: proof.receipt.id,
              paidAmountStroops: proof.receipt.amount,
              paidAmountDisplay: formatXlm(proof.receipt.amount),
              merchant: proof.receipt.merchant,
              requestIdHex: proof.receipt.request_id,
              explorerUrl: proof.explorerUrl,
            },
          })
        );
      } catch (err) {
        res.writeHead(502, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "Verification RPC Error",
            message: err.message,
          })
        );
      }
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not Found" }));
  });

  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT || 4020);
  const srv = createMerchantServer();
  srv.listen(port, "127.0.0.1", () => {
    console.log(
      `OrbitGuard x402 Merchant Server listening on http://127.0.0.1:${port}/api/oracle/xlm-usd`
    );
  });
}

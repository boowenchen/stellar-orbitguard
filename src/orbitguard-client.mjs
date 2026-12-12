import crypto from "node:crypto";
import {
  Account,
  Address,
  Contract,
  Keypair,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  rpc,
} from "@stellar/stellar-sdk";
import {
  DEFAULT_CONFIG,
  decodeGuardError,
  formatXlm,
  normalizeScVal,
} from "./config.mjs";

const DUMMY_SOURCE =
  "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

export class OrbitGuardClient {
  constructor(opts = {}) {
    this.rpcUrl = opts.rpcUrl || DEFAULT_CONFIG.rpcUrl;
    this.networkPassphrase =
      opts.networkPassphrase || DEFAULT_CONFIG.networkPassphrase;
    this.contractId = opts.contractId || DEFAULT_CONFIG.contractId;
    this.server = new rpc.Server(this.rpcUrl);
    this.contract = new Contract(this.contractId);
  }

  async simulateRead(method, args = [], sourcePublicKey = DUMMY_SOURCE) {
    const account = new Account(sourcePublicKey, "0");
    const tx = new TransactionBuilder(account, {
      fee: "100",
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(this.contract.call(method, ...args))
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      const decoded = decodeGuardError(sim.error);
      const err = new Error(
        decoded
          ? `OrbitGuard policy rejected (${decoded.name}, code #${decoded.code})`
          : `Simulation failed: ${sim.error}`
      );
      err.guardError = decoded;
      err.rawError = sim.error;
      throw err;
    }

    if (!sim.result || !sim.result.retval) {
      return null;
    }
    return normalizeScVal(scValToNative(sim.result.retval));
  }

  async getPolicy() {
    const raw = await this.simulateRead("get_policy");
    const remaining = await this.simulateRead("get_remaining_daily_budget");
    const balance = await this.simulateRead("vault_balance");
    const available = await this.simulateRead("available_balance");
    return {
      contractId: this.contractId,
      ...raw,
      remaining_daily_budget: remaining,
      vault_balance: balance,
      available_balance: available,
      formatted: {
        per_tx_limit: formatXlm(raw.per_tx_limit),
        daily_limit: formatXlm(raw.daily_limit),
        spent_today: formatXlm(raw.spent_today),
        remaining_daily_budget: formatXlm(remaining),
        vault_balance: formatXlm(balance),
        available_balance: formatXlm(available),
        total_spent: formatXlm(raw.total_spent),
      },
    };
  }

  async getMerchant(merchantAddress) {
    return this.simulateRead("get_merchant", [
      new Address(merchantAddress).toScVal(),
    ]);
  }

  async getReceipt(receiptId) {
    return this.simulateRead("get_receipt", [
      nativeToScVal(BigInt(receiptId), { type: "u64" }),
    ]);
  }

  async getEscrow(escrowId) {
    return this.simulateRead("get_escrow", [
      nativeToScVal(BigInt(escrowId), { type: "u64" }),
    ]);
  }

  async isRequestUsed(requestIdHex) {
    const buf = Buffer.from(requestIdHex.replace(/^0x/, ""), "hex");
    if (buf.length !== 32) {
      throw new Error("requestIdHex must be 32 bytes (64 hex chars)");
    }
    return this.simulateRead("is_request_used", [
      nativeToScVal(buf, { type: "bytes" }),
    ]);
  }

  /**
   * Simulate pay_x402 using the vault's configured agent address to verify
   * whether on-chain policy permits the payment (without spending gas).
   */
  async simulatePayX402({ merchant, amountStroops, requestIdHex, memo, agentPublicKey }) {
    const reqBuf = Buffer.from(requestIdHex.replace(/^0x/, ""), "hex");
    if (reqBuf.length !== 32) {
      throw new Error("requestIdHex must be 32 bytes (64 hex chars)");
    }
    const sourcePub = agentPublicKey || DEFAULT_CONFIG.demoAgent;
    const account = new Account(sourcePub, "0");
    const tx = new TransactionBuilder(account, {
      fee: "100",
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        this.contract.call(
          "pay_x402",
          new Address(merchant).toScVal(),
          nativeToScVal(BigInt(amountStroops), { type: "i128" }),
          nativeToScVal(reqBuf, { type: "bytes" }),
          nativeToScVal(memo || "x402-payment", { type: "string" })
        )
      )
      .setTimeout(30)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      const decoded = decodeGuardError(sim.error);
      return {
        allowed: false,
        guardError: decoded,
        error: sim.error,
      };
    }
    return {
      allowed: true,
      simulatedReceipt: sim.result?.retval
        ? normalizeScVal(scValToNative(sim.result.retval))
        : null,
      minResourceFee: sim.minResourceFee,
    };
  }

  /**
   * Broadcast a real signed pay_x402 transaction on Stellar Testnet.
   */
  async executePayX402({ agentSecret, merchant, amountStroops, requestIdHex, memo }) {
    const keypair = Keypair.fromSecret(agentSecret);
    const sourceAccount = await this.server.getAccount(keypair.publicKey());
    const reqBuf = Buffer.from(requestIdHex.replace(/^0x/, ""), "hex");
    if (reqBuf.length !== 32) {
      throw new Error("requestIdHex must be 32 bytes (64 hex chars)");
    }

    const tx = new TransactionBuilder(sourceAccount, {
      fee: "100000",
      networkPassphrase: this.networkPassphrase,
    })
      .addOperation(
        this.contract.call(
          "pay_x402",
          new Address(merchant).toScVal(),
          nativeToScVal(BigInt(amountStroops), { type: "i128" }),
          nativeToScVal(reqBuf, { type: "bytes" }),
          nativeToScVal(memo || "x402-payment", { type: "string" })
        )
      )
      .setTimeout(60)
      .build();

    const sim = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(sim)) {
      const decoded = decodeGuardError(sim.error);
      const err = new Error(
        decoded
          ? `OrbitGuard policy rejected (${decoded.name}, code #${decoded.code})`
          : `Simulation failed: ${sim.error}`
      );
      err.guardError = decoded;
      throw err;
    }

    const prepared = rpc.assembleTransaction(tx, sim).build();
    prepared.sign(keypair);

    const sent = await this.server.sendTransaction(prepared);
    if (sent.status === "ERROR") {
      throw new Error(`sendTransaction failed: ${JSON.stringify(sent.errorResult)}`);
    }

    // Poll for confirmation (up to 30s)
    for (let i = 0; i < 15; i++) {
      const res = await this.server.getTransaction(sent.hash);
      if (res.status === "SUCCESS") {
        const receipt = res.returnValue
          ? normalizeScVal(scValToNative(res.returnValue))
          : null;
        return {
          status: "SUCCESS",
          txHash: sent.hash,
          ledger: res.ledger,
          receipt,
          explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sent.hash}`,
        };
      }
      if (res.status === "FAILED") {
        throw new Error(`Transaction failed on-chain: ${sent.hash}`);
      }
      await new Promise((r) => setTimeout(r, 2000));
    }
    throw new Error(`Transaction confirmation timed out: ${sent.hash}`);
  }

  /**
   * Trustlessly verify an x402 payment transaction hash against Stellar RPC
   * and check that the returned PaymentReceipt matches merchant & minAmount.
   */
  async verifyPaymentTx(txHash, { expectedMerchant, minAmountStroops, expectedRequestIdHex } = {}) {
    const txRes = await this.server.getTransaction(txHash);
    if (txRes.status !== "SUCCESS") {
      return {
        verified: false,
        reason: `Transaction status is ${txRes.status}`,
        txHash,
      };
    }

    const receipt = txRes.returnValue
      ? normalizeScVal(scValToNative(txRes.returnValue))
      : null;

    if (!receipt || !receipt.merchant || !receipt.amount) {
      return {
        verified: false,
        reason: "Transaction did not return an OrbitGuard PaymentReceipt",
        txHash,
      };
    }

    if (expectedMerchant && receipt.merchant !== expectedMerchant) {
      return {
        verified: false,
        reason: `Merchant mismatch: expected ${expectedMerchant}, got ${receipt.merchant}`,
        receipt,
      };
    }

    if (minAmountStroops && BigInt(receipt.amount) < BigInt(minAmountStroops)) {
      return {
        verified: false,
        reason: `Amount too low: expected >= ${minAmountStroops}, got ${receipt.amount}`,
        receipt,
      };
    }

    if (
      expectedRequestIdHex &&
      receipt.request_id.toLowerCase() !== expectedRequestIdHex.replace(/^0x/, "").toLowerCase()
    ) {
      return {
        verified: false,
        reason: `request_id mismatch`,
        receipt,
      };
    }

    return {
      verified: true,
      txHash,
      ledger: txRes.ledger,
      receipt,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${txHash}`,
    };
  }
}

export function makeRequestIdHex(seedText) {
  return crypto.createHash("sha256").update(seedText).digest("hex");
}

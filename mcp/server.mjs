#!/usr/bin/env node
/**
 * Stellar OrbitGuard V3 — Unbound MCP Server (JSON-RPC 2.0 over stdio)
 *
 * Works with ANY OrbitGuard V3 Smart Account (Testnet or Mainnet) and ANY
 * standard third-party x402 v2 merchant endpoint (zero hardcoded contract lock-in).
 *
 * Exposed tools (5):
 *   1. orbitguard_account_status
 *   2. orbitguard_check_merchant
 *   3. orbitguard_simulate_transfer
 *   4. orbitguard_pay_x402
 *   5. orbitguard_verify_tx
 */
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { Address, Contract, Keypair, nativeToScVal } from "@stellar/stellar-sdk";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import {
  decodePaymentRequiredHeader,
  decodePaymentResponseHeader,
  encodePaymentSignatureHeader,
} from "@x402/core/http";
import { getNetworkConfig, normalizeNetworkName } from "../src/config.mjs";
import {
  createOrbitGuardX402Signer,
  derivePublicChallengeKeypair,
  getAccountState,
  getMerchantRule,
  normalizeMerchantAddress,
  simulateEnforcingAgentAction,
  verifyTxWithHorizonFallback,
} from "../src/orbitguard-v3-client.mjs";

export const TOOLS = [
  {
    name: "orbitguard_account_status",
    description:
      "Read live OrbitGuard V3 Smart Account state from Soroban RPC: USDC/token balance, per-payment / 1h / 24h sliding window limits & remaining budget, pause status, agent Ed25519 key, and sole ML-DSA-65 PqOwner details.",
    inputSchema: {
      type: "object",
      properties: {
        account_id: {
          type: "string",
          description:
            "OrbitGuard V3 Smart Account contract ID (C...). Defaults to ORBITGUARD_ACCOUNT_ID env var or docs/deployments.json for the chosen network.",
        },
        token_id: {
          type: "string",
          description: "Optional SAC token contract ID (C...). Defaults to config.token on-chain.",
        },
        network: {
          type: "string",
          enum: ["testnet", "mainnet"],
          description: "Stellar network (default: STELLAR_NETWORK env var or testnet).",
        },
        rpc_url: {
          type: "string",
          description: "Optional custom Soroban RPC URL override.",
        },
      },
    },
  },
  {
    name: "orbitguard_check_merchant",
    description:
      "Check whether a merchant address is allowlisted on an OrbitGuard V3 Smart Account and return its per-payment cap. Supports G..., C..., M... (muxed account), and Protocol 30 CAP-84 W... (muxed contract) with canonical address normalization.",
    inputSchema: {
      type: "object",
      properties: {
        merchant: {
          type: "string",
          description: "Merchant Stellar address (G..., C..., M..., or CAP-84 W...).",
        },
        account_id: {
          type: "string",
          description: "Optional OrbitGuard V3 Smart Account contract ID (C...).",
        },
        network: {
          type: "string",
          enum: ["testnet", "mainnet"],
        },
        rpc_url: {
          type: "string",
        },
      },
      required: ["merchant"],
    },
  },
  {
    name: "orbitguard_simulate_transfer",
    description:
      "Pre-flight a SAC token transfer from an OrbitGuard V3 Smart Account using real Ed25519 enforcing-mode simulation (__check_auth). Uses AGENT_SECRET if set, otherwise the public challenge keypair for dry-run inspection without spending funds.",
    inputSchema: {
      type: "object",
      properties: {
        to: {
          type: "string",
          description: "Recipient merchant address (G..., C..., M..., or CAP-84 W...).",
        },
        amount: {
          type: "string",
          description: "Transfer amount in smallest token units (e.g. '100000' = 0.01 USDC with 7 decimals).",
        },
        account_id: {
          type: "string",
          description: "Optional OrbitGuard V3 Smart Account contract ID (C...).",
        },
        token_id: {
          type: "string",
          description: "Optional SAC token contract ID (C...).",
        },
        network: {
          type: "string",
          enum: ["testnet", "mainnet"],
        },
        rpc_url: {
          type: "string",
        },
        public_challenge_seed: {
          type: "string",
          description: "Optional deterministic public challenge label when AGENT_SECRET is not set.",
        },
      },
      required: ["to", "amount"],
    },
  },
  {
    name: "orbitguard_pay_x402",
    description:
      "Pay any standard third-party HTTP 402 (x402 v2) API using an OrbitGuard V3 Smart Account. Fetches the URL, parses PAYMENT-REQUIRED, pre-flights against __check_auth, and—only when AGENT_SECRET is set and dry_run is not true—signs with ExactStellarScheme + createOrbitGuardX402Signer and retries with PAYMENT-SIGNATURE to retrieve HTTP 200 and PAYMENT-RESPONSE.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Target standard x402 v2 HTTP(S) endpoint URL.",
        },
        method: {
          type: "string",
          description: "HTTP method (default: GET).",
        },
        headers: {
          type: "object",
          description: "Optional extra HTTP request headers.",
        },
        body: {
          type: "string",
          description: "Optional HTTP request body string.",
        },
        account_id: {
          type: "string",
          description: "Optional OrbitGuard V3 Smart Account contract ID (C...).",
        },
        network: {
          type: "string",
          enum: ["testnet", "mainnet"],
        },
        rpc_url: {
          type: "string",
        },
        horizon_url: {
          type: "string",
        },
        dry_run: {
          type: "boolean",
          description:
            "If true, stop after enforcing policy pre-flight and never transmit PAYMENT-SIGNATURE.",
        },
      },
      required: ["url"],
    },
  },
  {
    name: "orbitguard_verify_tx",
    description:
      "Verify a Stellar transaction hash via Soroban RPC with automatic fallback to Horizon for older transactions beyond the RPC retention window.",
    inputSchema: {
      type: "object",
      properties: {
        tx_hash: {
          type: "string",
          description: "64-character hex Stellar transaction hash.",
        },
        network: {
          type: "string",
          enum: ["testnet", "mainnet"],
        },
        rpc_url: {
          type: "string",
        },
        horizon_url: {
          type: "string",
        },
      },
      required: ["tx_hash"],
    },
  },
];

function resolveRuntimeContext(args = {}) {
  const net = getNetworkConfig(args.network, {
    accountId: args.account_id,
    tokenId: args.token_id,
    rpcUrl: args.rpc_url,
    horizonUrl: args.horizon_url,
  });
  return net;
}

function requireAccountId(net) {
  if (!net.accountId) {
    throw new Error(
      `No OrbitGuard account_id specified and docs/deployments.json[${net.network}].accountId is empty. Pass account_id (C...) or set ORBITGUARD_ACCOUNT_ID.`
    );
  }
  return net.accountId;
}

function resolveAgentKeypair(net, overrideSeedLabel) {
  if (process.env.AGENT_SECRET) {
    return {
      keypair: Keypair.fromSecret(process.env.AGENT_SECRET),
      mode: "env-agent-secret",
    };
  }
  const label = overrideSeedLabel || net.publicChallengeSeed;
  return {
    keypair: derivePublicChallengeKeypair(label),
    mode: "public-challenge-seed",
    seedLabel: label,
  };
}

/**
 * Parse a standard x402 v2 PAYMENT-REQUIRED response from either the
 * `PAYMENT-REQUIRED` header (base64 JSON) or the HTTP 402 JSON body.
 */
export function parseX402PaymentRequired(response, bodyText = "") {
  const headerVal =
    response.headers.get("payment-required") || response.headers.get("PAYMENT-REQUIRED");
  if (headerVal) {
    return decodePaymentRequiredHeader(headerVal);
  }
  if (bodyText) {
    const parsed = JSON.parse(bodyText);
    if (parsed && Array.isArray(parsed.accepts)) {
      return parsed;
    }
  }
  throw new Error(
    "HTTP 402 response did not include a valid x402 v2 PAYMENT-REQUIRED header or accepts[] body."
  );
}

function selectStellarRequirement(paymentRequired, preferredNetwork) {
  const accepts = Array.isArray(paymentRequired?.accepts) ? paymentRequired.accepts : [];
  const stellarAccepts = accepts.filter(
    (req) =>
      req &&
      req.scheme === "exact" &&
      typeof req.network === "string" &&
      req.network.startsWith("stellar:")
  );
  if (stellarAccepts.length === 0) {
    return null;
  }
  if (preferredNetwork) {
    const preferredCaip2 =
      normalizeNetworkName(preferredNetwork) === "mainnet" ? "stellar:pubnet" : "stellar:testnet";
    const exact = stellarAccepts.find((r) => r.network === preferredCaip2);
    if (exact) return exact;
  }
  return stellarAccepts[0];
}

export async function handleToolCall(name, args = {}, deps = {}) {
  const fetchImpl = deps.fetchImpl || globalThis.fetch;

  switch (name) {
    case "orbitguard_account_status": {
      const net = resolveRuntimeContext(args);
      const smartAccountId = requireAccountId(net);
      const state = await getAccountState({
        rpcUrl: net.rpcUrl,
        networkPassphrase: net.networkPassphrase,
        smartAccountId,
        tokenId: net.tokenId || undefined,
        pqOwnerId: net.pqOwnerId || undefined,
        tokenSymbol: net.tokenSymbol,
        tokenDecimals: net.tokenDecimals,
      });
      return {
        network: net.network,
        rpcUrl: net.rpcUrl,
        ...state,
      };
    }

    case "orbitguard_check_merchant": {
      const net = resolveRuntimeContext(args);
      const smartAccountId = requireAccountId(net);
      return await getMerchantRule({
        rpcUrl: net.rpcUrl,
        networkPassphrase: net.networkPassphrase,
        smartAccountId,
        merchant: args.merchant,
        tokenSymbol: net.tokenSymbol,
        tokenDecimals: net.tokenDecimals,
      });
    }

    case "orbitguard_simulate_transfer": {
      const net = resolveRuntimeContext(args);
      const smartAccountId = requireAccountId(net);
      if (!net.tokenId) {
        throw new Error("token_id is required when not configured in deployments.json.");
      }
      const normalized = normalizeMerchantAddress(args.to);
      const amount = BigInt(args.amount);
      const signerInfo = resolveAgentKeypair(net, args.public_challenge_seed);
      const tokenContract = new Contract(net.tokenId);

      const sim = await simulateEnforcingAgentAction({
        rpcUrl: net.rpcUrl,
        networkPassphrase: net.networkPassphrase,
        smartAccountId,
        agentKp: signerInfo.keypair,
        makeOperation: () =>
          tokenContract.call(
            "transfer",
            new Address(smartAccountId).toScVal(),
            new Address(normalized.input).toScVal(),
            nativeToScVal(amount, { type: "i128" })
          ),
      });

      return {
        network: net.network,
        smartAccountId,
        tokenId: net.tokenId,
        signerMode: signerInfo.mode,
        signerPublicKey: signerInfo.keypair.publicKey(),
        recipient: normalized,
        amount: amount.toString(),
        allowed: sim.ok,
        category: sim.category,
        detail: sim.detail,
        contractError: sim.contractError,
        hostError: sim.hostError,
        minResourceFee: sim.minResourceFee,
        eventsCount: sim.eventsCount,
        authCredTypes: sim.authCredTypes,
      };
    }

    case "orbitguard_pay_x402": {
      if (!args.url || typeof args.url !== "string") {
        throw new Error("url is required.");
      }
      const reqMethod = (args.method || "GET").toUpperCase();
      const reqHeaders = { ...(args.headers || {}) };
      const reqInit = {
        method: reqMethod,
        headers: reqHeaders,
        ...(args.body !== undefined ? { body: args.body } : {}),
      };

      // Step 1: Probe target x402 endpoint
      const firstRes = await fetchImpl(args.url, reqInit);
      const firstText = await firstRes.text();
      if (firstRes.status !== 402) {
        let parsedBody = firstText;
        try {
          parsedBody = JSON.parse(firstText);
        } catch {}
        return {
          status: firstRes.status,
          paid: false,
          note: "Endpoint did not require HTTP 402 payment.",
          body: parsedBody,
        };
      }

      // Step 2: Parse standard x402 v2 PAYMENT-REQUIRED
      const paymentRequired = parseX402PaymentRequired(firstRes, firstText);
      const requirement = selectStellarRequirement(paymentRequired, args.network);
      if (!requirement) {
        return {
          status: 402,
          paid: false,
          error: "No Stellar exact payment requirement offered in accepts[].",
          accepts: paymentRequired.accepts || [],
        };
      }

      const targetNetKey = requirement.network === "stellar:pubnet" ? "mainnet" : "testnet";
      const net = resolveRuntimeContext({
        ...args,
        network: targetNetKey,
        token_id: requirement.asset,
      });
      const smartAccountId = requireAccountId(net);
      const signerInfo = resolveAgentKeypair(net);
      const normalizedPayTo = normalizeMerchantAddress(requirement.payTo);

      // Step 3: Enforcing policy pre-flight against OrbitGuardAccount::__check_auth
      const tokenContract = new Contract(requirement.asset);
      const preflight = await simulateEnforcingAgentAction({
        rpcUrl: net.rpcUrl,
        networkPassphrase: net.networkPassphrase,
        smartAccountId,
        agentKp: signerInfo.keypair,
        makeOperation: () =>
          tokenContract.call(
            "transfer",
            new Address(smartAccountId).toScVal(),
            new Address(requirement.payTo).toScVal(),
            nativeToScVal(BigInt(requirement.amount), { type: "i128" })
          ),
      });

      if (!preflight.ok) {
        return {
          status: 403,
          paid: false,
          blockedByOrbitGuard: preflight.blocked,
          category: preflight.category,
          detail: preflight.detail,
          contractError: preflight.contractError,
          hostError: preflight.hostError,
          recipient: normalizedPayTo,
          requirement,
        };
      }

      // Step 4: Safety guard — never spend real funds without explicit AGENT_SECRET and non-dry_run
      if (args.dry_run || !process.env.AGENT_SECRET) {
        return {
          status: 402,
          paid: false,
          mode: "preflight-only",
          policyPreFlightPassed: true,
          signerMode: signerInfo.mode,
          smartAccountId,
          recipient: normalizedPayTo,
          requirement,
          preflight: {
            category: preflight.category,
            minResourceFee: preflight.minResourceFee,
            authCredTypes: preflight.authCredTypes,
          },
          note: args.dry_run
            ? "dry_run=true: policy pre-flight passed; payment signature was not transmitted."
            : "AGENT_SECRET is not set: ran read-only enforcing pre-flight using the public challenge seed without moving funds. Set AGENT_SECRET to authorize live x402 settlement.",
        };
      }

      // Step 5: Live standard x402 v2 payment via ExactStellarScheme + createOrbitGuardX402Signer
      const x402Signer = createOrbitGuardX402Signer(smartAccountId, signerInfo.keypair);
      const scheme = new ExactStellarScheme(x402Signer, {
        url: net.rpcUrl,
        horizonUrl: net.horizonUrl,
      });
      const x402Version = paymentRequired.x402Version || 2;
      const schemePayload = await scheme.createPaymentPayload(x402Version, requirement);
      const fullPayload = {
        x402Version,
        ...(paymentRequired.resource ? { resource: paymentRequired.resource } : {}),
        accepted: requirement,
        payload: schemePayload.payload,
      };
      const paymentSignatureHeader = encodePaymentSignatureHeader(fullPayload);

      const secondRes = await fetchImpl(args.url, {
        ...reqInit,
        headers: {
          ...reqHeaders,
          "PAYMENT-SIGNATURE": paymentSignatureHeader,
        },
      });
      const secondText = await secondRes.text();
      let secondBody = secondText;
      try {
        secondBody = JSON.parse(secondText);
      } catch {}

      let paymentResponse = null;
      const payRespHeader =
        secondRes.headers.get("payment-response") || secondRes.headers.get("PAYMENT-RESPONSE");
      if (payRespHeader) {
        try {
          paymentResponse = decodePaymentResponseHeader(payRespHeader);
        } catch {
          paymentResponse = { raw: payRespHeader };
        }
      }

      return {
        status: secondRes.status,
        paid: secondRes.ok,
        mode: "live-x402-v2",
        smartAccountId,
        requirement,
        paymentResponse,
        body: secondBody,
      };
    }

    case "orbitguard_verify_tx": {
      const net = resolveRuntimeContext(args);
      return await verifyTxWithHorizonFallback({
        rpcUrl: net.rpcUrl,
        horizonUrl: net.horizonUrl,
        txHash: args.tx_hash,
        explorerBase: net.explorerBase,
        fetchImpl,
      });
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export async function handleRpcMessage(msg, deps = {}) {
  if (!msg || typeof msg !== "object") return null;
  const { id, method, params } = msg;

  if (method === "notifications/initialized") {
    return null;
  }

  try {
    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: {
            name: "stellar-orbitguard-mcp",
            version: "3.0.0",
          },
        },
      };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: TOOLS },
      };
    }

    if (method === "tools/call") {
      const data = await handleToolCall(params?.name, params?.arguments || {}, deps);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(data, null, 2),
            },
          ],
        },
      };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32000,
        message: err.message,
        ...(err.classification ? { data: err.classification } : {}),
      },
    };
  }
}

function sendJson(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const reply = await handleRpcMessage(msg);
      if (reply) sendJson(reply);
    } catch (err) {
      sendJson({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err.message}` },
      });
    }
  });
}

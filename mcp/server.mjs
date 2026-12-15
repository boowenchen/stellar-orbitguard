#!/usr/bin/env node
/**
 * OrbitGuard MCP Server (Model Context Protocol — JSON-RPC 2.0 over stdio)
 *
 * Gives any AI agent (Claude, Cursor, Antigravity, Codex, custom agents) safe,
 * policy-enforced visibility and x402 payment execution over a Stellar Soroban
 * OrbitGuard smart-vault contract.
 */
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { OrbitGuardClient, makeRequestIdHex } from "../src/orbitguard-client.mjs";
import { DEFAULT_CONFIG } from "../src/config.mjs";

const client = new OrbitGuardClient();

const TOOLS = [
  {
    name: "orbitguard_status",
    description:
      "Read live on-chain OrbitGuard policy configuration, remaining daily spending budget, pause state, and vault token balances from Stellar Testnet.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "orbitguard_check_merchant",
    description:
      "Check whether a Stellar merchant address is allowlisted in the OrbitGuard contract, its per-transaction cap, and cumulative paid stats.",
    inputSchema: {
      type: "object",
      properties: {
        merchant: {
          type: "string",
          description: "Stellar G... or C... address of the merchant.",
        },
      },
      required: ["merchant"],
    },
  },
  {
    name: "orbitguard_get_receipt",
    description:
      "Fetch an immutable on-chain x402 PaymentReceipt by numeric receipt ID.",
    inputSchema: {
      type: "object",
      properties: {
        receipt_id: { type: "integer", minimum: 1 },
      },
      required: ["receipt_id"],
    },
  },
  {
    name: "orbitguard_get_escrow",
    description:
      "Fetch an on-chain EscrowRecord by numeric escrow ID to inspect lock status, expiry timestamp, and merchant.",
    inputSchema: {
      type: "object",
      properties: {
        escrow_id: { type: "integer", minimum: 1 },
      },
      required: ["escrow_id"],
    },
  },
  {
    name: "orbitguard_simulate_payment",
    description:
      "Pre-flight simulate an x402 payment against the live Soroban contract to confirm whether on-chain policy (allowlist, per-tx cap, merchant cap, daily limit, replay check, kill-switch) permits it without spending gas.",
    inputSchema: {
      type: "object",
      properties: {
        merchant: { type: "string" },
        amount_stroops: {
          type: "string",
          description: "Amount in stroops (1 XLM = 10000000 stroops).",
        },
        request_id_hex: {
          type: "string",
          description: "Optional 64-char hex SHA-256 request ID; generated from memo if omitted.",
        },
        memo: { type: "string" },
      },
      required: ["merchant", "amount_stroops"],
    },
  },
  {
    name: "orbitguard_fetch_x402",
    description:
      "Fetch an HTTP 402 paywalled URL. Parses X-402 challenge headers, pre-flights against OrbitGuard on-chain policy, and either settles live (if AGENT_SECRET env var is set) or verifies with a supplied tx_hash.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target HTTP(S) x402 endpoint URL." },
        tx_hash: {
          type: "string",
          description: "Optional existing verified pay_x402 transaction hash to present as proof.",
        },
      },
      required: ["url"],
    },
  },
];

async function handleToolCall(name, args = {}) {
  switch (name) {
    case "orbitguard_status":
      return await client.getPolicy();

    case "orbitguard_check_merchant": {
      const rule = await client.getMerchant(args.merchant);
      return rule
        ? { approved: Boolean(rule.enabled), rule }
        : { approved: false, merchant: args.merchant, rule: null };
    }

    case "orbitguard_get_receipt":
      return await client.getReceipt(args.receipt_id);

    case "orbitguard_get_escrow":
      return await client.getEscrow(args.escrow_id);

    case "orbitguard_simulate_payment": {
      const reqHex =
        args.request_id_hex ||
        makeRequestIdHex(`${args.merchant}:${args.amount_stroops}:${args.memo || Date.now()}`);
      return await client.simulatePayX402({
        merchant: args.merchant,
        amountStroops: args.amount_stroops,
        requestIdHex: reqHex,
        memo: args.memo || "mcp-preflight",
      });
    }

    case "orbitguard_fetch_x402": {
      const first = await fetch(args.url);
      if (first.status !== 402) {
        return { status: first.status, body: await first.text() };
      }
      const challenge = await first.json();
      const pay = challenge.payment || {};
      const txHash = args.tx_hash;

      if (txHash) {
        const second = await fetch(args.url, {
          headers: { "X-402-Tx-Hash": txHash },
        });
        return {
          status: second.status,
          mode: "existing-proof",
          body: await second.json(),
        };
      }

      // Pre-flight check on-chain policy first
      const sim = await client.simulatePayX402({
        merchant: pay.merchant,
        amountStroops: pay.amountStroops,
        requestIdHex: pay.requestIdHex,
        memo: `x402:${args.url}`.slice(0, 64),
      });

      if (!sim.allowed) {
        return {
          status: 403,
          blockedByOrbitGuard: true,
          reason: sim.guardError || sim.error,
          challenge: pay,
        };
      }

      if (!process.env.AGENT_SECRET) {
        return {
          status: 402,
          policyPreFlightPassed: true,
          note: "Set AGENT_SECRET environment variable to auto-sign and settle live on Stellar Testnet, or pass tx_hash.",
          challenge: pay,
          simulation: sim,
        };
      }

      const settled = await client.executePayX402({
        agentSecret: process.env.AGENT_SECRET,
        merchant: pay.merchant,
        amountStroops: pay.amountStroops,
        requestIdHex: pay.requestIdHex,
        memo: `x402:${args.url}`.slice(0, 64),
      });

      const unlocked = await fetch(args.url, {
        headers: {
          "X-402-Tx-Hash": settled.txHash,
          "X-402-Request-Id": pay.requestIdHex,
        },
      });
      return {
        status: unlocked.status,
        mode: "live-settlement",
        settlement: settled,
        body: await unlocked.json(),
      };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

function sendJson(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

export async function handleRpcMessage(msg) {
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
            version: "1.0.0",
            contractId: DEFAULT_CONFIG.contractId,
            network: DEFAULT_CONFIG.network,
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
      const data = await handleToolCall(params?.name, params?.arguments || {});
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
        data: err.guardError || undefined,
      },
    };
  }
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

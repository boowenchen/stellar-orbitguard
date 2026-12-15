import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { DEFAULT_CONFIG, decodeGuardError, formatXlm } from "../src/config.mjs";
import { OrbitGuardClient, makeRequestIdHex } from "../src/orbitguard-client.mjs";
import { createMerchantServer } from "../demo/x402-merchant-server.mjs";
import { handleRpcMessage } from "../mcp/server.mjs";

test("decodeGuardError parses Soroban contract error codes", () => {
  assert.deepEqual(decodeGuardError("HostError: Error(Contract, #6)"), {
    code: 6,
    name: "MerchantNotApproved",
  });
  assert.deepEqual(decodeGuardError("Error(Contract, #9)"), {
    code: 9,
    name: "ExceedsDailyLimit",
  });
  assert.equal(decodeGuardError("unrelated error"), null);
});

test("formatXlm formats stroops accurately", () => {
  assert.equal(formatXlm("10000000"), "1 XLM");
  assert.equal(formatXlm("125000000"), "12.5 XLM");
  assert.equal(formatXlm("0"), "0 XLM");
});

test("MCP JSON-RPC initialize and tools/list expose 6 OrbitGuard tools", async () => {
  const initRes = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {},
  });
  assert.equal(initRes.result.serverInfo.name, "stellar-orbitguard-mcp");

  const listRes = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
    params: {},
  });
  const names = listRes.result.tools.map((t) => t.name);
  assert.equal(names.length, 6);
  assert.ok(names.includes("orbitguard_status"));
  assert.ok(names.includes("orbitguard_fetch_x402"));
});

test("MCP stdio server entrypoint responds to JSON-RPC initialize across platforms", async () => {
  const serverPath = fileURLToPath(new URL("../mcp/server.mjs", import.meta.url));
  const child = spawn(process.execPath, [serverPath], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  const line = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error("MCP stdio server timed out on initialize"));
    }, 5000);

    let buf = "";
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const nl = buf.indexOf("\n");
      if (nl !== -1) {
        clearTimeout(timer);
        resolve(buf.slice(0, nl));
      }
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("exit", (code) => {
      if (!buf.includes("\n")) {
        clearTimeout(timer);
        reject(new Error(`MCP stdio server exited early with code ${code}`));
      }
    });

    child.stdin.write(
      JSON.stringify({ jsonrpc: "2.0", id: 99, method: "initialize", params: {} }) + "\n"
    );
  });

  child.kill();
  const parsed = JSON.parse(line);
  assert.equal(parsed.id, 99);
  assert.equal(parsed.result.serverInfo.name, "stellar-orbitguard-mcp");
  assert.equal(parsed.result.serverInfo.contractId, DEFAULT_CONFIG.contractId);
});

test("Live Testnet: MCP orbitguard_status + guard simulation + HTTP 402 end-to-end verification", async () => {
  const client = new OrbitGuardClient();

  // 1. MCP live status query
  const statusRpc = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "orbitguard_status", arguments: {} },
  });
  const policy = JSON.parse(statusRpc.result.content[0].text);
  assert.equal(policy.contractId, DEFAULT_CONFIG.contractId);
  assert.equal(policy.paused, false);
  assert.ok(BigInt(policy.vault_balance) > 0n);

  // 2. Rogue merchant blocked on-chain in simulation
  const rogue = await client.simulatePayX402({
    merchant: DEFAULT_CONFIG.demoRogueMerchant,
    amountStroops: "10000000",
    requestIdHex: makeRequestIdHex("test-rogue-blocked"),
    memo: "test-rogue",
  });
  assert.equal(rogue.allowed, false);
  assert.equal(rogue.guardError?.name, "MerchantNotApproved");

  // 3. HTTP 402 server challenge -> verify real Testnet pay_x402 tx -> 200 OK
  const srv = createMerchantServer({ client });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  const url = `http://127.0.0.1:${port}/api/oracle/xlm-usd`;
  try {
    const r402 = await fetch(url);
    assert.equal(r402.status, 402);

    const r200 = await fetch(url, {
      headers: { "X-402-Tx-Hash": DEFAULT_CONFIG.verifiedTxHashes.payX402 },
    });
    assert.equal(r200.status, 200);
    const data = await r200.json();
    assert.equal(data.unlocked, true);
    assert.equal(data.settlementProof.txHash, DEFAULT_CONFIG.verifiedTxHashes.payX402);
  } finally {
    srv.close();
  }
});

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
  Account,
  Address,
  Keypair,
  MuxedAccount,
  Networks,
  StrKey,
  encodeMuxedContractAddress,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { isClientStellarSigner } from "@x402/stellar";
import { encodePaymentRequiredHeader } from "@x402/core/http";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  ACCOUNT_ERROR_CODES,
  PQ_DOMAIN_CONTEXT,
  PUBLIC_CHALLENGE_SEEDS,
  REPO_ROOT,
  decodeAccountError,
  formatTokenAmount,
  getNetworkConfig,
} from "../src/config.mjs";
import {
  classifySimulationError,
  createOrbitGuardX402Signer,
  derivePublicChallengeKeypair,
  getAuthEntryAddress,
  getAuthEntryAddressCredentials,
  normalizeMerchantAddress,
  signPqOwnerEntry,
  verifyPqSignature,
  verifyTxWithHorizonFallback,
} from "../src/orbitguard-v3-client.mjs";
import {
  TOOLS,
  handleRpcMessage,
  parseX402PaymentRequired,
} from "../mcp/server.mjs";

const SAMPLE_CONTRACT_ID = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
const SAMPLE_G_ACCOUNT = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

function buildDummyAuthEntry(contractId, version = "v1", nonce = 42n) {
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: Address.fromString(contractId).toScAddress(),
    functionName: "transfer",
    args: [],
  });
  const rootInvocation = new xdr.SorobanAuthorizedInvocation({
    function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invokeArgs),
    subInvocations: [],
  });
  const addrCreds = new xdr.SorobanAddressCredentials({
    address: Address.fromString(contractId).toScAddress(),
    nonce,
    signatureExpirationLedger: 1000,
    signature: xdr.ScVal.scvVoid(),
  });
  const credentials =
    version === "v2"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(addrCreds)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(addrCreds);
  return new xdr.SorobanAuthorizationEntry({ credentials, rootInvocation });
}

test("1. Deterministic public challenge keypair derivation is stable and distinct across networks", () => {
  const t1 = derivePublicChallengeKeypair(PUBLIC_CHALLENGE_SEEDS.testnet);
  const t2 = derivePublicChallengeKeypair("ORBITGUARD-V3-PUBLIC-CHALLENGE-TESTNET");
  const m1 = derivePublicChallengeKeypair(PUBLIC_CHALLENGE_SEEDS.mainnet);

  assert.equal(t1.publicKey(), t2.publicKey());
  assert.deepEqual(Buffer.from(t1.rawPublicKey()), Buffer.from(t2.rawPublicKey()));
  assert.notEqual(t1.publicKey(), m1.publicKey());
  assert.equal(t1.rawPublicKey().length, 32);
  assert.equal(StrKey.isValidEd25519PublicKey(t1.publicKey()), true);
  assert.equal(StrKey.isValidEd25519PublicKey(m1.publicKey()), true);
});

test("2. createOrbitGuardX402Signer satisfies ClientStellarSigner and signs V1 & V2 auth entries with Vec<AccountSignature>", async () => {
  const agentKp = derivePublicChallengeKeypair("ORBITGUARD-V3-UNIT-SIGNER");
  const signer = createOrbitGuardX402Signer(SAMPLE_CONTRACT_ID, agentKp);

  assert.equal(isClientStellarSigner(signer), true);
  assert.equal(signer.address, SAMPLE_CONTRACT_ID);

  // Verify signAuthEntry returns a 64-byte base64 Ed25519 signature and agent public key
  const authSig = await signer.signAuthEntry(Buffer.from("sample-preimage").toString("base64"));
  assert.equal(authSig.signerAddress, agentKp.publicKey());
  assert.equal(Buffer.from(authSig.signedAuthEntry, "base64").length, 64);

  // Verify authorizeEntry works on both V1 sorobanCredentialsAddress and V2 sorobanCredentialsAddressV2
  for (const version of ["v1", "v2"]) {
    const entry = buildDummyAuthEntry(SAMPLE_CONTRACT_ID, version, version === "v1" ? 11n : 22n);
    assert.equal(getAuthEntryAddress(entry), SAMPLE_CONTRACT_ID);

    const signed = await signer.authorizeEntry(entry, null, 2000, Networks.TESTNET);
    const credInfo = getAuthEntryAddressCredentials(signed);
    assert.ok(credInfo, `Expected credentials extracted for ${version}`);
    assert.equal(
      credInfo.type,
      version === "v1" ? "sorobanCredentialsAddress" : "sorobanCredentialsAddressV2"
    );

    const decodedSigs = scValToNative(credInfo.addressCreds.signature);
    assert.equal(Array.isArray(decodedSigs), true);
    assert.equal(decodedSigs.length, 1);
    assert.deepEqual(Buffer.from(decodedSigs[0].public_key), Buffer.from(agentKp.rawPublicKey()));
    assert.equal(decodedSigs[0].signature.length, 64);
  }
});

test("3. ML-DSA-65 post-quantum keygen/sign/verify round-trip (1,952 B PK, 3,309 B sig, orbitguard.pq.v3 context)", async () => {
  const { publicKey, secretKey } = ml_dsa65.keygen();
  assert.equal(publicKey.length, 1952);

  const payload = new Uint8Array(32).fill(0x5a);
  const rawSig = ml_dsa65.sign(payload, secretKey, { context: PQ_DOMAIN_CONTEXT });
  assert.equal(rawSig.length, 3309);

  assert.equal(verifyPqSignature({ signature: rawSig, payload, publicKey }), true);

  // 1-bit corruption must fail
  const corrupted = new Uint8Array(rawSig);
  corrupted[0] ^= 0x01;
  assert.equal(verifyPqSignature({ signature: corrupted, payload, publicKey }), false);

  // Wrong domain separation context must fail
  assert.equal(
    verifyPqSignature({ signature: rawSig, payload, publicKey, context: "wrong.context" }),
    false
  );

  // signPqOwnerEntry attaches a 3,309-byte Bytes ScVal for both V1 and V2 auth entries
  for (const version of ["v1", "v2"]) {
    const entry = buildDummyAuthEntry(SAMPLE_CONTRACT_ID, version, version === "v1" ? 77n : 88n);
    const signed = await signPqOwnerEntry({
      entry,
      pqSecretKey: secretKey,
      validUntilLedger: 5000,
      networkPassphrase: Networks.TESTNET,
    });
    const credInfo = getAuthEntryAddressCredentials(signed);
    const sigBytes = scValToNative(credInfo.addressCreds.signature);
    assert.equal(sigBytes.length, 3309);
  }
});

test("4. Merchant address normalization supports G..., C..., M..., and CAP-84 W...", () => {
  const gNorm = normalizeMerchantAddress(SAMPLE_G_ACCOUNT);
  assert.equal(gNorm.kind, "G_ACCOUNT");
  assert.equal(gNorm.canonicalAddress, SAMPLE_G_ACCOUNT);
  assert.equal(gNorm.isMuxed, false);

  const cNorm = normalizeMerchantAddress(SAMPLE_CONTRACT_ID);
  assert.equal(cNorm.kind, "C_CONTRACT");
  assert.equal(cNorm.canonicalAddress, SAMPLE_CONTRACT_ID);
  assert.equal(cNorm.isMuxed, false);

  const mAddr = new MuxedAccount(new Account(SAMPLE_G_ACCOUNT, "0"), "2026122601").accountId();
  const mNorm = normalizeMerchantAddress(mAddr);
  assert.equal(mNorm.kind, "M_MUXED_ACCOUNT");
  assert.equal(mNorm.canonicalAddress, SAMPLE_G_ACCOUNT);
  assert.equal(mNorm.muxedId, "2026122601");
  assert.equal(mNorm.isMuxed, true);

  const wAddr = encodeMuxedContractAddress(SAMPLE_CONTRACT_ID, "402001");
  const wNorm = normalizeMerchantAddress(wAddr);
  assert.equal(wNorm.kind, "W_MUXED_CONTRACT");
  assert.equal(wNorm.canonicalAddress, SAMPLE_CONTRACT_ID);
  assert.equal(wNorm.muxedId, "402001");
  assert.equal(wNorm.isMuxed, true);

  assert.throws(() => normalizeMerchantAddress("INVALID_ADDRESS"));
});

test("5. MCP JSON-RPC initialize, tools/list (5 unbound tools), and x402 PAYMENT-REQUIRED parsing", async () => {
  const initReply = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
  });
  assert.equal(initReply.jsonrpc, "2.0");
  assert.equal(initReply.id, 1);
  assert.equal(initReply.result.serverInfo.name, "stellar-orbitguard-mcp");
  assert.equal(initReply.result.serverInfo.version, "3.0.0");
  // Unbound: serverInfo must not lock onto a hardcoded contractId
  assert.equal("contractId" in initReply.result.serverInfo, false);

  const notifReply = await handleRpcMessage({
    jsonrpc: "2.0",
    method: "notifications/initialized",
  });
  assert.equal(notifReply, null);

  const listReply = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
  });
  const toolNames = listReply.result.tools.map((t) => t.name);
  assert.equal(TOOLS.length, 5);
  assert.deepEqual(toolNames, [
    "orbitguard_account_status",
    "orbitguard_check_merchant",
    "orbitguard_simulate_transfer",
    "orbitguard_pay_x402",
    "orbitguard_verify_tx",
  ]);

  const unknownReply = await handleRpcMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "nonexistent/method",
  });
  assert.equal(unknownReply.error.code, -32601);

  // Verify x402 v2 PAYMENT-REQUIRED header decoding
  const sampleReq = {
    x402Version: 2,
    accepts: [
      {
        scheme: "exact",
        network: "stellar:testnet",
        amount: "100000",
        asset: SAMPLE_CONTRACT_ID,
        payTo: SAMPLE_G_ACCOUNT,
        maxTimeoutSeconds: 60,
        extra: { areFeesSponsored: true },
      },
    ],
  };
  const encodedHeader = encodePaymentRequiredHeader(sampleReq);
  const mockRes = new Response("", {
    status: 402,
    headers: { "PAYMENT-REQUIRED": encodedHeader },
  });
  const decoded = parseX402PaymentRequired(mockRes, "");
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.accepts[0].payTo, SAMPLE_G_ACCOUNT);
  assert.equal(decoded.accepts[0].amount, "100000");
});

test("6. Host vs Contract vs RPC error classifier separates all 18 AccountErrors, Host traps, and infra errors", () => {
  const allowed = classifySimulationError("");
  assert.equal(allowed.category, "ALLOWED");
  assert.equal(allowed.blocked, false);

  for (const [codeStr, info] of Object.entries(ACCOUNT_ERROR_CODES)) {
    const code = Number(codeStr);
    const errText = `HostError: Error(Contract, #${code})`;
    const classified = classifySimulationError(errText);
    assert.equal(classified.category, "CONTRACT_BLOCKED");
    assert.equal(classified.blocked, true);
    assert.equal(classified.contractError.code, code);
    assert.equal(classified.contractError.name, info.name);

    const decoded = decodeAccountError(errText);
    assert.equal(decoded.code, code);
    assert.equal(decoded.name, info.name);
  }

  for (const hostErr of [
    "HostError: Error(Auth, InvalidAction)",
    "Unauthorized function call for contract",
    "HostError: Error(Crypto, InvalidInput) in ml_dsa_65_verify",
  ]) {
    const classified = classifySimulationError(hostErr);
    assert.equal(classified.category, "HOST_BLOCKED", `Expected HOST_BLOCKED for: ${hostErr}`);
    assert.equal(classified.blocked, true);
  }

  for (const infraErr of [
    "RPC request timed out after 15000ms",
    "MissingValue: contract instance not found on ledger",
    "Invalid XDR envelope",
  ]) {
    const classified = classifySimulationError(infraErr);
    assert.equal(classified.category, "RPC_ERROR", `Expected RPC_ERROR for: ${infraErr}`);
    assert.equal(classified.blocked, false);
  }

  // Config + formatting sanity
  const net = getNetworkConfig("testnet");
  assert.equal(net.publicChallengeSeed, PUBLIC_CHALLENGE_SEEDS.testnet);
  assert.equal(formatTokenAmount("100000", 7, "USDC"), "0.01 USDC");
  assert.equal(formatTokenAmount("50000000", 7, "USDC"), "5.00 USDC");
});

test("7. Zero Stellar secret keys (S[A-Z2-7]{55}) exist anywhere in the repository", () => {
  const secretRegex = /\bS[A-Z2-7]{55}\b/g;
  const skipDirs = new Set([".git", "node_modules", "target"]);
  const skipFiles = new Set(["package-lock.json", "Cargo.lock"]);
  const binaryExts = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".wasm", ".pdf", ".mp4"]);
  const findings = [];

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else {
        if (skipFiles.has(entry.name)) continue;
        if (binaryExts.has(path.extname(entry.name).toLowerCase())) continue;
        const content = fs.readFileSync(fullPath, "utf8");
        const matches = content.match(secretRegex);
        if (matches) {
          findings.push({
            file: path.relative(REPO_ROOT, fullPath),
            count: matches.length,
          });
        }
      }
    }
  }

  walk(REPO_ROOT);
  assert.deepEqual(
    findings,
    [],
    `Found Stellar secret key pattern(s) in repository: ${JSON.stringify(findings)}`
  );
});

test("8. verifyTxWithHorizonFallback falls back cleanly to Horizon and validates tx_hash format", async () => {
  const txHash = "a".repeat(64);
  const mockFetchOk = async (url) => {
    assert.equal(url, `https://horizon-testnet.stellar.org/transactions/${txHash}`);
    return new Response(
      JSON.stringify({
        successful: true,
        ledger: 123456,
        created_at: "2026-12-26T14:00:00Z",
        fee_charged: "10000",
        operation_count: 1,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const okRes = await verifyTxWithHorizonFallback({
    rpcUrl: null,
    horizonUrl: "https://horizon-testnet.stellar.org",
    txHash,
    fetchImpl: mockFetchOk,
  });
  assert.equal(okRes.found, true);
  assert.equal(okRes.source, "horizon");
  assert.equal(okRes.status, "SUCCESS");
  assert.equal(okRes.successful, true);
  assert.equal(okRes.ledger, 123456);

  const mockFetch404 = async () => new Response("not found", { status: 404 });
  const missRes = await verifyTxWithHorizonFallback({
    rpcUrl: null,
    horizonUrl: "https://horizon-testnet.stellar.org",
    txHash,
    fetchImpl: mockFetch404,
  });
  assert.equal(missRes.found, false);
  assert.equal(missRes.status, "NOT_FOUND");

  await assert.rejects(
    () =>
      verifyTxWithHorizonFallback({
        rpcUrl: null,
        horizonUrl: "https://horizon-testnet.stellar.org",
        txHash: "not-a-valid-hash",
      }),
    /Invalid Stellar transaction hash/
  );
});


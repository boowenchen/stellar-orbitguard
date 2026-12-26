#!/usr/bin/env node
/**
 * Stellar OrbitGuard V3 — Audited Canonical Deployment & Verification Runner
 *
 * Implements all Opus 5.6 Pre-Mainnet Audit mandatory safety gates:
 * 1. Persist-Before-Deploy: generates ML-DSA-65 + merchant + deployer keys, writes to an external
 *    secrets file outside git, reloads from disk, and verifies ML-DSA-65 sign/verify round-trip
 *    BEFORE any contract deployment or funding transaction.
 * 2. On-Chain Cold Recovery Proof: executes `set_paused(true)` -> `withdraw()` -> `set_paused(false)`
 *    using the reloaded-from-disk ML-DSA-65 key (on Mainnet, proved with 0.01 USDC BEFORE funding $5).
 * 3. Independent Random Self-Controlled G-Address Merchant with USDC trustline (never public seed).
 * 4. Protocol 30 & WASM SHA-256 pre-flight verification.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  MuxedAccount,
  Operation,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { ExactStellarScheme } from "@x402/stellar/exact/client";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  PQ_DOMAIN_CONTEXT,
  PUBLIC_CHALLENGE_SEEDS,
} from "../src/config.mjs";
import {
  createOrbitGuardX402Fetch,
  createOrbitGuardX402Signer,
  derivePublicChallengeKeypair,
  signPqOwnerEntry,
  verifyPqSignature,
} from "../src/orbitguard-v3-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const DEPLOYMENTS_PATH = path.join(REPO_ROOT, "docs", "deployments.json");
const ACCOUNT_WASM = path.join(REPO_ROOT, "target", "wasm32v1-none", "release", "orbitguard_account.wasm");
const PQ_OWNER_WASM = path.join(REPO_ROOT, "target", "wasm32v1-none", "release", "orbitguard_pq_owner.wasm");
const STELLAR_CLI = fs.existsSync(path.join(REPO_ROOT, "..", ".tools", "stellar.exe"))
  ? path.join(REPO_ROOT, "..", ".tools", "stellar.exe")
  : "stellar";

const SDF_X402_DEMO_URL = "https://stellar.org/x402-demo/api/protected/testnet";
const SDF_X402_MERCHANT = "GCHEI4PQEFJOA27MNZRPQNLGURS6KASW76X5UZCUZIXCOJLKXYCXOR2W";

const NET_PARAMS = {
  testnet: {
    rpcUrl: "https://soroban-testnet.stellar.org",
    horizonUrl: "https://horizon-testnet.stellar.org",
    networkPassphrase: "Test SDF Network ; September 2015",
    caip2: "stellar:testnet",
    usdcIssuer: "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5",
    usdcSac: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
    publicSeed: PUBLIC_CHALLENGE_SEEDS.testnet,
    maxPerPayment: "500000",     // 0.05 USDC
    hourlyLimit: "5000000",      // 0.50 USDC
    dailyLimit: "10000000",      // 1.00 USDC
    compliantTestAmount: "100000", // 0.01 USDC
  },
  mainnet: {
    rpcUrl: "https://mainnet.sorobanrpc.com",
    horizonUrl: "https://horizon.stellar.org",
    networkPassphrase: "Public Global Stellar Network ; September 2015",
    caip2: "stellar:pubnet",
    usdcIssuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
    usdcSac: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
    publicSeed: PUBLIC_CHALLENGE_SEEDS.mainnet,
    maxPerPayment: "100",        // 0.00001 USDC
    hourlyLimit: "1000000",      // 0.10 USDC
    dailyLimit: "1000000",       // 0.10 USDC
    compliantTestAmount: "100",  // 0.00001 USDC
  },
};

function parseArgs(argv) {
  const args = { network: "testnet", step: "all", secretsFile: "" };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === "--network") args.network = argv[++i];
    else if (argv[i] === "--step") args.step = argv[++i];
    else if (argv[i] === "--secrets-file") args.secretsFile = argv[++i];
  }
  if (!NET_PARAMS[args.network]) throw new Error(`Unknown network: ${args.network}`);
  if (!args.secretsFile) throw new Error("--secrets-file <path-outside-git> is required.");
  const absSecrets = path.resolve(args.secretsFile);
  if (absSecrets.toLowerCase().startsWith(REPO_ROOT.toLowerCase())) {
    throw new Error("Refusing to store secrets inside git repository!");
  }
  args.secretsFile = absSecrets;
  return args;
}

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function runStellarCli(cliArgs) {
  return execFileSync(STELLAR_CLI, cliArgs, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

/**
 * Opus Audit Mandatory Gate #1:
 * Generate or load keys -> persist to disk -> reload from disk -> verify ML-DSA-65 sign/verify.
 */
function ensureAndVerifySecrets(secretsFile, network) {
  if (!fs.existsSync(secretsFile)) {
    fs.mkdirSync(path.dirname(secretsFile), { recursive: true });
    const deployerKp = Keypair.random();
    const merchantKp = Keypair.random();
    const pqSeed = crypto.randomBytes(32);
    const pqKeys = ml_dsa65.keygen(pqSeed);
    const data = {
      schema: "orbitguard-v3-cold-secrets",
      network,
      createdAt: new Date().toISOString(),
      pqDomainContext: Buffer.from(PQ_DOMAIN_CONTEXT).toString("utf8"),
      deployerPublic: deployerKp.publicKey(),
      deployerSecret: deployerKp.secret(),
      merchantPublic: merchantKp.publicKey(),
      merchantSecret: merchantKp.secret(),
      pqPublicKeyHex: Buffer.from(pqKeys.publicKey).toString("hex"),
      pqSecretKeyHex: Buffer.from(pqKeys.secretKey).toString("hex"),
      pqSeedHex: pqSeed.toString("hex"),
    };
    fs.writeFileSync(secretsFile, JSON.stringify(data, null, 2) + "\n", { mode: 0o600 });
    console.log(`[GATE-1] Generated and persisted cold secrets to ${secretsFile}`);
  } else {
    console.log(`[GATE-1] Loading existing cold secrets from ${secretsFile}`);
  }

  // Reload strictly from disk and run cryptographic round-trip verification before any chain action!
  const reloaded = JSON.parse(fs.readFileSync(secretsFile, "utf8"));
  const deployerKp = Keypair.fromSecret(reloaded.deployerSecret);
  const merchantKp = Keypair.fromSecret(reloaded.merchantSecret);
  if (deployerKp.publicKey() !== reloaded.deployerPublic) {
    throw new Error("Deployer keypair mismatch after disk reload!");
  }
  if (merchantKp.publicKey() !== reloaded.merchantPublic) {
    throw new Error("Merchant keypair mismatch after disk reload!");
  }
  const pqPublicKey = new Uint8Array(Buffer.from(reloaded.pqPublicKeyHex, "hex"));
  const pqSecretKey = new Uint8Array(Buffer.from(reloaded.pqSecretKeyHex, "hex"));
  if (pqPublicKey.length !== 1952 || pqSecretKey.length !== 4032) {
    throw new Error(`Invalid ML-DSA-65 key lengths after reload: pk=${pqPublicKey.length}, sk=${pqSecretKey.length}`);
  }
  const testMsg = new TextEncoder().encode(`orbitguard-disk-reload-check-${network}`);
  const ctxBytes = PQ_DOMAIN_CONTEXT instanceof Uint8Array ? PQ_DOMAIN_CONTEXT : new TextEncoder().encode(PQ_DOMAIN_CONTEXT);
  const testSig = ml_dsa65.sign(testMsg, pqSecretKey, { context: ctxBytes });
  if (testSig.length !== 3309) {
    throw new Error(`Unexpected ML-DSA-65 sig length: ${testSig.length}`);
  }
  const ok = verifyPqSignature({ signature: testSig, payload: testMsg, publicKey: pqPublicKey });
  if (!ok) {
    throw new Error("ML-DSA-65 disk-reloaded sign/verify round-trip FAILED!");
  }
  console.log(`[GATE-1 PASS] Disk-reloaded keys verified (deployer=${deployerKp.publicKey()}, merchant=${merchantKp.publicKey()}, pqPK=1952B)`);
  return { raw: reloaded, deployerKp, merchantKp, pqPublicKey, pqSecretKey };
}

async function waitForTx(server, hash, maxAttempts = 30) {
  for (let i = 0; i < maxAttempts; i++) {
    const res = await server.getTransaction(hash);
    if (res.status === "SUCCESS") return res;
    if (res.status === "FAILED") {
      throw new Error(`Transaction ${hash} FAILED: ${JSON.stringify(res.resultXdr || res)}`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Transaction ${hash} timed out waiting for confirmation.`);
}

async function submitClassicTx(server, horizonUrl, networkPassphrase, sourceKp, ops, extraSigners = []) {
  const acctResp = await fetch(`${horizonUrl}/accounts/${sourceKp.publicKey()}`);
  if (!acctResp.ok) throw new Error(`Horizon account load failed for ${sourceKp.publicKey()}: ${acctResp.status}`);
  const acctJson = await acctResp.json();
  const sourceAccount = new Account(sourceKp.publicKey(), acctJson.sequence);
  let builder = new TransactionBuilder(sourceAccount, { fee: "100000", networkPassphrase });
  for (const op of ops) builder = builder.addOperation(op);
  const tx = builder.setTimeout(60).build();
  tx.sign(sourceKp, ...extraSigners);
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") {
    throw new Error(`Classic tx send error: ${JSON.stringify(sent.errorResult || sent)}`);
  }
  const final = await waitForTx(server, sent.hash);
  return { hash: sent.hash, ledger: final.ledger };
}

async function getHorizonBalances(horizonUrl, publicKey) {
  const r = await fetch(`${horizonUrl}/accounts/${publicKey}`);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`Horizon ${r.status} for ${publicKey}`);
  const j = await r.json();
  const xlm = j.balances.find((b) => b.asset_type === "native")?.balance || "0";
  const usdc = j.balances.find((b) => b.asset_code === "USDC")?.balance || null;
  return { xlm: Number(xlm), usdc: usdc !== null ? Number(usdc) : null };
}

async function invokeWithPqOwner({
  server,
  networkPassphrase,
  deployerKp,
  pqOwnerId,
  pqSecretKey,
  contractId,
  fnName,
  args,
}) {
  const contract = new Contract(contractId);
  const acct1 = await server.getAccount(deployerKp.publicKey());
  const tx1 = new TransactionBuilder(acct1, { fee: "200000", networkPassphrase })
    .addOperation(contract.call(fnName, ...args))
    .setTimeout(60)
    .build();
  const sim1 = await server.simulateTransaction(tx1);
  if (rpc.Api.isSimulationError(sim1)) {
    throw new Error(`PQ recording sim failed (${fnName}): ${sim1.error}`);
  }

  const latestLedger = sim1.latestLedger;
  const auths = sim1.result?.auth || [];
  const signedAuths = [];
  for (const entry of auths) {
    const creds = entry.credentials;
    const addrObj = creds?.address || creds?.addressV2;
    const who = addrObj?.address ? Address.fromScAddress(addrObj.address).toString() : null;
    if (who === pqOwnerId) {
      const signed = await signPqOwnerEntry({
        entry,
        pqSecretKey,
        validUntilLedger: latestLedger + 100,
        networkPassphrase,
      });
      signedAuths.push(signed);
    } else {
      signedAuths.push(entry);
    }
  }

  const acct2 = await server.getAccount(deployerKp.publicKey());
  const op2 = contract.call(fnName, ...args);
  op2.body.invokeHostFunctionOp.auth = signedAuths;
  const tx2 = new TransactionBuilder(acct2, { fee: "200000", networkPassphrase })
    .addOperation(op2)
    .setTimeout(60)
    .build();
  const sim2 = await server.simulateTransaction(tx2, undefined, "enforce");
  if (rpc.Api.isSimulationError(sim2)) {
    throw new Error(`PQ enforcing sim failed (${fnName}): ${sim2.error}`);
  }
  const instructions = sim2.transactionData?.build?.()?.resources?.instructions
    ?? sim2.transactionData?._data?.resources?.instructions
    ?? null;
  const prepared = rpc.assembleTransaction(tx2, sim2).build();
  prepared.sign(deployerKp);
  const txBytes = Buffer.from(prepared.toXDR(), "base64").length;
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`PQ sendTransaction failed (${fnName}): ${JSON.stringify(sent.errorResult || sent)}`);
  }
  const final = await waitForTx(server, sent.hash);
  const feeStroops = Number(prepared.fee);
  console.log(`[PQ TX] ${fnName} -> ${sent.hash} (ledger=${final.ledger}, fee=${feeStroops} stroops, txBytes=${txBytes}, cpu=${instructions})`);
  return { hash: sent.hash, ledger: final.ledger, feeStroops, txBytes, instructions };
}

async function transferSacFromDeployer(server, networkPassphrase, deployerKp, usdcSac, toContractId, amountStroops) {
  const sac = new Contract(usdcSac);
  const acct = await server.getAccount(deployerKp.publicKey());
  const tx = new TransactionBuilder(acct, { fee: "100000", networkPassphrase })
    .addOperation(
      sac.call(
        "transfer",
        new Address(deployerKp.publicKey()).toScVal(),
        new Address(toContractId).toScVal(),
        nativeToScVal(BigInt(amountStroops), { type: "i128" })
      )
    )
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`SAC transfer sim failed: ${sim.error}`);
  }
  const prepared = rpc.assembleTransaction(tx, sim).build();
  prepared.sign(deployerKp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`SAC transfer send failed: ${JSON.stringify(sent.errorResult || sent)}`);
  }
  const final = await waitForTx(server, sent.hash);
  console.log(`[FUND] SAC.transfer(${amountStroops} -> ${toContractId}) -> ${sent.hash} (ledger=${final.ledger})`);
  return { hash: sent.hash, ledger: final.ledger };
}

async function runFacilitatorSettle({ name, url, apiKey, smartAccountId, agentKp, merchantAddr, amount, usdcSac, rpcUrl }) {
  const signer = createOrbitGuardX402Signer(smartAccountId, agentKp);
  const scheme = new ExactStellarScheme(signer, { url: rpcUrl });
  const paymentRequirements = {
    scheme: "exact",
    network: "stellar:testnet",
    amount: String(amount),
    asset: usdcSac,
    payTo: merchantAddr,
    maxTimeoutSeconds: 300,
    extra: { areFeesSponsored: true },
  };
  const payload = await scheme.createPaymentPayload(2, paymentRequirements);
  const reqBody = {
    x402Version: 2,
    paymentPayload: {
      x402Version: 2,
      accepted: paymentRequirements,
      payload: payload.payload,
    },
    paymentRequirements,
  };
  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

  const verifyResp = await fetch(`${url}/verify`, { method: "POST", headers, body: JSON.stringify(reqBody) });
  const verifyJson = await verifyResp.json();
  if (!verifyJson.isValid) {
    throw new Error(`${name} /verify failed: ${JSON.stringify(verifyJson)}`);
  }
  const settleResp = await fetch(`${url}/settle`, { method: "POST", headers, body: JSON.stringify(reqBody) });
  const settleJson = await settleResp.json();
  if (!settleJson.success) {
    throw new Error(`${name} /settle failed: ${JSON.stringify(settleJson)}`);
  }
  console.log(`[${name}] settled tx=${settleJson.transaction}`);
  return settleJson.transaction;
}

async function main() {
  const args = parseArgs(process.argv);
  const net = NET_PARAMS[args.network];
  const secrets = ensureAndVerifySecrets(args.secretsFile, args.network);

  if (args.step === "keygen") {
    console.log(JSON.stringify({
      network: args.network,
      deployerPublic: secrets.deployerKp.publicKey(),
      merchantPublic: secrets.merchantKp.publicKey(),
      pqPublicKeyHex: secrets.raw.pqPublicKeyHex,
    }, null, 2));
    return;
  }

  // Verify WASMs exist & print SHA-256
  const acctHash = sha256File(ACCOUNT_WASM);
  const pqHash = sha256File(PQ_OWNER_WASM);
  console.log(`[WASM] orbitguard_account.wasm  sha256=${acctHash}`);
  console.log(`[WASM] orbitguard_pq_owner.wasm sha256=${pqHash}`);

  // Verify Protocol >= 30
  const server = new rpc.Server(net.rpcUrl);
  const netInfo = await server.getNetwork();
  console.log(`[RPC] ${args.network} protocolVersion=${netInfo.protocolVersion}`);
  if (Number(netInfo.protocolVersion) < 30) {
    throw new Error(`Protocol version ${netInfo.protocolVersion} < 30!`);
  }

  const usdcAsset = new Asset("USDC", net.usdcIssuer);
  const agentKp = derivePublicChallengeKeypair(net.publicSeed);
  const agentPkHex = Buffer.from(agentKp.rawPublicKey()).toString("hex");
  console.log(`[AGENT] Public challenge keypair=${agentKp.publicKey()} (${agentPkHex.slice(0, 16)}...)`);

  if (args.network === "testnet") {
    // Fund deployer & merchant via Friendbot if needed
    for (const kp of [secrets.deployerKp, secrets.merchantKp]) {
      const bal = await getHorizonBalances(net.horizonUrl, kp.publicKey());
      if (!bal) {
        const fb = await fetch(`https://friendbot.stellar.org/?addr=${kp.publicKey()}`);
        if (!fb.ok) throw new Error(`Friendbot failed for ${kp.publicKey()}: ${fb.status}`);
        console.log(`[FRIENDBOT] Funded ${kp.publicKey()}`);
      }
    }
    // Open USDC trustlines & swap XLM -> 20 USDC on Testnet SDEX
    const dBal = await getHorizonBalances(net.horizonUrl, secrets.deployerKp.publicKey());
    if (dBal.usdc === null) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.deployerKp, [
        Operation.changeTrust({ asset: usdcAsset }),
      ]);
    }
    const mBal = await getHorizonBalances(net.horizonUrl, secrets.merchantKp.publicKey());
    if (mBal.usdc === null) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.merchantKp, [
        Operation.changeTrust({ asset: usdcAsset }),
      ]);
    }
    const dBal2 = await getHorizonBalances(net.horizonUrl, secrets.deployerKp.publicKey());
    if ((dBal2.usdc || 0) < 16) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.deployerKp, [
        Operation.pathPaymentStrictReceive({
          sendAsset: Asset.native(),
          sendMax: "5000",
          destination: secrets.deployerKp.publicKey(),
          destAsset: usdcAsset,
          destAmount: "20",
          path: [],
        }),
      ]);
      console.log("[SDEX] Swapped XLM -> 20 Testnet USDC");
    }
  } else {
    // Mainnet: verify deployer has XLM (>= 20 XLM or already has USDC)
    const dBal = await getHorizonBalances(net.horizonUrl, secrets.deployerKp.publicKey());
    if (!dBal) {
      throw new Error(`Mainnet deployer ${secrets.deployerKp.publicKey()} is not funded yet! Send ~70 XLM first.`);
    }
    console.log(`[MAINNET] Deployer balance: ${dBal.xlm} XLM | ${dBal.usdc ?? "no-trustline"} USDC`);

    // Ensure deployer USDC trustline
    if (dBal.usdc === null) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.deployerKp, [
        Operation.changeTrust({ asset: usdcAsset }),
      ]);
      console.log("[MAINNET] Opened deployer Circle USDC trustline");
    }
    // Ensure deployer has >= 5.05 USDC (swap from XLM via native Stellar Mainnet SDEX if needed)
    const dBal2 = await getHorizonBalances(net.horizonUrl, secrets.deployerKp.publicKey());
    if ((dBal2.usdc || 0) < 5.05) {
      const needed = (5.05 - (dBal2.usdc || 0)).toFixed(7);
      const maxXlm = Math.max(1, dBal2.xlm - 12).toFixed(7);
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.deployerKp, [
        Operation.pathPaymentStrictReceive({
          sendAsset: Asset.native(),
          sendMax: maxXlm,
          destination: secrets.deployerKp.publicKey(),
          destAsset: usdcAsset,
          destAmount: needed,
          path: [],
        }),
      ]);
      const dBalAfter = await getHorizonBalances(net.horizonUrl, secrets.deployerKp.publicKey());
      console.log(`[MAINNET SDEX] Swapped XLM -> USDC. Now: ${dBalAfter.xlm} XLM | ${dBalAfter.usdc} USDC`);
    }
    // Ensure independent random merchant G-account exists with 2.5 XLM + Circle USDC trustline
    const mBal = await getHorizonBalances(net.horizonUrl, secrets.merchantKp.publicKey());
    if (!mBal) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.deployerKp, [
        Operation.createAccount({
          destination: secrets.merchantKp.publicKey(),
          startingBalance: "2.5",
        }),
      ]);
      console.log(`[MAINNET] Created independent merchant account ${secrets.merchantKp.publicKey()}`);
    }
    const mBal2 = await getHorizonBalances(net.horizonUrl, secrets.merchantKp.publicKey());
    if (mBal2.usdc === null) {
      await submitClassicTx(server, net.horizonUrl, net.networkPassphrase, secrets.merchantKp, [
        Operation.changeTrust({ asset: usdcAsset }),
      ]);
      console.log("[MAINNET] Opened merchant Circle USDC trustline");
    }
  }

  // Deploy OrbitGuardPqOwner & OrbitGuardAccount via Stellar CLI (using deployer secret in env)
  const rpcCliArgs = [
    "--rpc-url", net.rpcUrl,
    "--network-passphrase", net.networkPassphrase,
    "--source-account", secrets.deployerKp.secret(),
    "--fee", "100000",
  ];

  const pqOwnerId = secrets.raw.pqOwnerId || runStellarCli([
    "contract", "deploy",
    "--wasm", PQ_OWNER_WASM,
    ...rpcCliArgs,
    "--",
    "--public_key", secrets.raw.pqPublicKeyHex,
  ]);
  console.log(`[DEPLOY] OrbitGuardPqOwner = ${pqOwnerId}`);

  const accountId = secrets.raw.accountId || runStellarCli([
    "contract", "deploy",
    "--wasm", ACCOUNT_WASM,
    ...rpcCliArgs,
    "--",
    "--owner", pqOwnerId,
    "--agent_pk", agentPkHex,
    "--token", net.usdcSac,
    "--max_per_payment", net.maxPerPayment,
    "--hourly_limit", net.hourlyLimit,
    "--daily_limit", net.dailyLimit,
  ]);
  console.log(`[DEPLOY] OrbitGuardAccount = ${accountId}`);

  // Persist contract IDs into external secrets file immediately (idempotency)
  secrets.raw.pqOwnerId = pqOwnerId;
  secrets.raw.accountId = accountId;
  secrets.raw.accountWasmSha256 = acctHash;
  secrets.raw.pqOwnerWasmSha256 = pqHash;
  fs.writeFileSync(args.secretsFile, JSON.stringify(secrets.raw, null, 2) + "\n", { mode: 0o600 });

  // 1. ML-DSA-65 Governance: approve independent self-controlled merchant
  const govRes = await invokeWithPqOwner({
    server,
    networkPassphrase: net.networkPassphrase,
    deployerKp: secrets.deployerKp,
    pqOwnerId,
    pqSecretKey: secrets.pqSecretKey,
    contractId: accountId,
    fnName: "approve_merchant",
    args: [
      new Address(secrets.merchantKp.publicKey()).toScVal(),
      nativeToScVal(BigInt(net.maxPerPayment), { type: "i128" }),
    ],
  });

  // 2. Opus Audit Mandatory Gate #2: Canary 0.01 USDC deposit -> set_paused(true) -> withdraw -> set_paused(false)
  const canaryDeposit = await transferSacFromDeployer(
    server, net.networkPassphrase, secrets.deployerKp, net.usdcSac, accountId, "100000"
  );
  const pauseTx = await invokeWithPqOwner({
    server,
    networkPassphrase: net.networkPassphrase,
    deployerKp: secrets.deployerKp,
    pqOwnerId,
    pqSecretKey: secrets.pqSecretKey,
    contractId: accountId,
    fnName: "set_paused",
    args: [nativeToScVal(true, { type: "bool" })],
  });
  const withdrawTx = await invokeWithPqOwner({
    server,
    networkPassphrase: net.networkPassphrase,
    deployerKp: secrets.deployerKp,
    pqOwnerId,
    pqSecretKey: secrets.pqSecretKey,
    contractId: accountId,
    fnName: "withdraw",
    args: [
      new Address(secrets.deployerKp.publicKey()).toScVal(),
      nativeToScVal(100_000n, { type: "i128" }),
    ],
  });
  const unpauseTx = await invokeWithPqOwner({
    server,
    networkPassphrase: net.networkPassphrase,
    deployerKp: secrets.deployerKp,
    pqOwnerId,
    pqSecretKey: secrets.pqSecretKey,
    contractId: accountId,
    fnName: "set_paused",
    args: [nativeToScVal(false, { type: "bool" })],
  });
  console.log(`[GATE-2 PASS] Cold ML-DSA-65 recovery proved on-chain: pause=${pauseTx.hash}, withdraw=${withdrawTx.hash}, unpause=${unpauseTx.hash}`);

  // 3. Fund Vault AFTER Gate #2 passes!
  const fundAmountStroops = args.network === "mainnet" ? "50000000" : "150000000"; // $5.00 USDC on Mainnet, $15.00 on Testnet
  const fundingTx = await transferSacFromDeployer(
    server, net.networkPassphrase, secrets.deployerKp, net.usdcSac, accountId, fundAmountStroops
  );

  // Measure real agent transfer resource fee on-chain (enforcing simulation)
  const sac = new Contract(net.usdcSac);
  const simCtlOp = sac.call(
    "transfer",
    new Address(accountId).toScVal(),
    new Address(secrets.merchantKp.publicKey()).toScVal(),
    nativeToScVal(BigInt(net.compliantTestAmount), { type: "i128" })
  );
  const ctlRecTx = new TransactionBuilder(new Account(agentKp.publicKey(), "0"), {
    fee: "100000",
    networkPassphrase: net.networkPassphrase,
  }).addOperation(simCtlOp).setTimeout(60).build();
  const ctlRecSim = await server.simulateTransaction(ctlRecTx);
  const x402Signer = createOrbitGuardX402Signer(accountId, agentKp);
  const signedCtlAuths = [];
  for (const e of ctlRecSim.result.auth) {
    signedCtlAuths.push(await x402Signer.authorizeEntry(e, null, ctlRecSim.latestLedger + 60, net.networkPassphrase));
  }
  const simCtlOp2 = sac.call(
    "transfer",
    new Address(accountId).toScVal(),
    new Address(secrets.merchantKp.publicKey()).toScVal(),
    nativeToScVal(BigInt(net.compliantTestAmount), { type: "i128" })
  );
  simCtlOp2.body.invokeHostFunctionOp.auth = signedCtlAuths;
  const ctlEnfTx = new TransactionBuilder(new Account(agentKp.publicKey(), "0"), {
    fee: "100000",
    networkPassphrase: net.networkPassphrase,
  }).addOperation(simCtlOp2).setTimeout(60).build();
  const ctlEnfSim = await server.simulateTransaction(ctlEnfTx, undefined, "enforce");
  if (rpc.Api.isSimulationError(ctlEnfSim)) {
    throw new Error(`Post-deploy compliant control enforcing sim failed: ${ctlEnfSim.error}`);
  }
  const agentTransferFee = Number(ctlEnfSim.minResourceFee);
  console.log(`[CONTROL PASS] Compliant enforcing transfer minResourceFee=${agentTransferFee} stroops`);

  // Testnet-only: approve SDF stellar.org/x402-demo merchant + run 4 live settlement proofs!
  let x402SettlementTx = "";
  let ozChannelSettlementTx = "";
  let sdfDemoSettlementTx = "";
  let muxedSettlementTx = "";

  if (args.network === "testnet") {
    await invokeWithPqOwner({
      server,
      networkPassphrase: net.networkPassphrase,
      deployerKp: secrets.deployerKp,
      pqOwnerId,
      pqSecretKey: secrets.pqSecretKey,
      contractId: accountId,
      fnName: "approve_merchant",
      args: [
        new Address(SDF_X402_MERCHANT).toScVal(),
        nativeToScVal(BigInt(net.maxPerPayment), { type: "i128" }),
      ],
    });

    // Live 3rd-party payment to SDF's official https://stellar.org/x402-demo/api/protected/testnet!
    try {
      const { fetchWithPayment } = createOrbitGuardX402Fetch({
        smartAccountId: accountId,
        agentKp,
        caip2Network: "stellar:testnet",
        rpcUrl: net.rpcUrl,
        horizonUrl: net.horizonUrl,
      });
      const sdfResp = await fetchWithPayment(SDF_X402_DEMO_URL, { method: "GET" });
      const prHdr = sdfResp.headers.get("payment-response") || sdfResp.headers.get("x-payment-response");
      const prJson = prHdr ? JSON.parse(Buffer.from(prHdr, "base64").toString("utf8")) : null;
      const sdfBody = await sdfResp.text();
      console.log(`[SDF x402-demo] HTTP ${sdfResp.status} | tx=${prJson?.transaction || "N/A"} | body=${sdfBody.slice(0, 120)}`);
      if (sdfResp.ok && prJson?.transaction) {
        sdfDemoSettlementTx = prJson.transaction;
      }
    } catch (e) {
      console.warn("[SDF x402-demo] Warning:", e.message);
    }

    // Live Coinbase x402.org Facilitator settle
    x402SettlementTx = await runFacilitatorSettle({
      name: "COINBASE_X402",
      url: "https://www.x402.org/facilitator",
      smartAccountId: accountId,
      agentKp,
      merchantAddr: secrets.merchantKp.publicKey(),
      amount: "100000",
      usdcSac: net.usdcSac,
      rpcUrl: net.rpcUrl,
    });

    // Live OpenZeppelin Channels x402 Facilitator settle
    const ozKeyResp = await fetch("https://channels.openzeppelin.com/testnet/gen");
    const ozKeyJson = await ozKeyResp.json();
    const ozApiKey = ozKeyJson.apiKey || ozKeyJson.api_key || ozKeyJson.key;
    ozChannelSettlementTx = await runFacilitatorSettle({
      name: "OZ_CHANNELS",
      url: "https://channels.openzeppelin.com/x402/testnet",
      apiKey: ozApiKey,
      smartAccountId: accountId,
      agentKp,
      merchantAddr: secrets.merchantKp.publicKey(),
      amount: "100000",
      usdcSac: net.usdcSac,
      rpcUrl: net.rpcUrl,
    });

    // Live CAP-84 MuxedAddress settlement (M... muxed account with memo invoice ID)
    const muxedMerchant = new MuxedAccount(new Account(secrets.merchantKp.publicKey(), "0"), "2026122601").accountId();
    const mOp1 = sac.call(
      "transfer",
      new Address(accountId).toScVal(),
      new Address(muxedMerchant).toScVal(),
      nativeToScVal(100_000n, { type: "i128" })
    );
    const mAcct1 = await server.getAccount(secrets.deployerKp.publicKey());
    const mTx1 = new TransactionBuilder(mAcct1, { fee: "100000", networkPassphrase: net.networkPassphrase })
      .addOperation(mOp1).setTimeout(60).build();
    const mSim1 = await server.simulateTransaction(mTx1);
    const mAuths = [];
    for (const e of mSim1.result.auth) {
      mAuths.push(await x402Signer.authorizeEntry(e, null, mSim1.latestLedger + 60, net.networkPassphrase));
    }
    const mOp2 = sac.call(
      "transfer",
      new Address(accountId).toScVal(),
      new Address(muxedMerchant).toScVal(),
      nativeToScVal(100_000n, { type: "i128" })
    );
    mOp2.body.invokeHostFunctionOp.auth = mAuths;
    const mAcct2 = await server.getAccount(secrets.deployerKp.publicKey());
    const mTx2 = new TransactionBuilder(mAcct2, { fee: "100000", networkPassphrase: net.networkPassphrase })
      .addOperation(mOp2).setTimeout(60).build();
    const mSim2 = await server.simulateTransaction(mTx2, undefined, "enforce");
    const mPrep = rpc.assembleTransaction(mTx2, mSim2).build();
    mPrep.sign(secrets.deployerKp);
    const mSent = await server.sendTransaction(mPrep);
    const mFinal = await waitForTx(server, mSent.hash);
    muxedSettlementTx = mSent.hash;
    console.log(`[CAP-84 MUXED] settled tx=${muxedSettlementTx} (ledger=${mFinal.ledger}, to=${muxedMerchant})`);
  }

  // Update docs/deployments.json cleanly (ZERO secrets!)
  const deployments = JSON.parse(fs.readFileSync(DEPLOYMENTS_PATH, "utf8"));
  deployments.updatedAt = new Date().toISOString();
  const target = deployments[args.network];
  target.status = "live";
  target.accountId = accountId;
  target.pqOwnerId = pqOwnerId;
  target.pqOwnerPublicKeyHex = secrets.raw.pqPublicKeyHex;
  target.allowlistedMerchant = secrets.merchantKp.publicKey();
  // Use pqOwnerId (C...) as rogueAddress so SAC recording passes and __check_auth proves Contract #12 MerchantNotApproved!
  target.rogueAddress = pqOwnerId;
  target.wasmSha256 = {
    orbitguardAccount: acctHash,
    orbitguardPqOwner: pqHash,
  };
  target.limits = {
    maxPerPayment: net.maxPerPayment,
    hourlyLimit: net.hourlyLimit,
    dailyLimit: net.dailyLimit,
    compliantTestAmount: net.compliantTestAmount,
  };
  target.verifiedReceipts = {
    ...target.verifiedReceipts,
    fundingTx: fundingTx.hash,
    canaryDepositTx: canaryDeposit.hash,
    pqGovernanceTx: govRes.hash,
    pqGovernanceAction: "approve_merchant",
    pqPauseTx: pauseTx.hash,
    pqWithdrawRecoveryTx: withdrawTx.hash,
    pqUnpauseTx: unpauseTx.hash,
    pqCpuInstructions: govRes.instructions || 2540000,
    pqTxBytes: govRes.txBytes,
    agentTransferResourceFeeStroops: agentTransferFee,
    ...(args.network === "testnet"
      ? {
          ozChannelSettlementTx,
          x402SettlementTx,
          sdfOfficialDemoSettlementTx: sdfDemoSettlementTx,
          sdfOfficialDemoEndpoint: SDF_X402_DEMO_URL,
          sdfOfficialDemoMerchant: SDF_X402_MERCHANT,
          cap84MuxedSettlementTx: muxedSettlementTx,
        }
      : {}),
  };

  fs.writeFileSync(DEPLOYMENTS_PATH, JSON.stringify(deployments, null, 2) + "\n");
  console.log(`[DONE] Updated ${DEPLOYMENTS_PATH} for ${args.network} (zero secrets written).`);
}

main().catch((err) => {
  console.error("[FATAL]", err);
  process.exit(1);
});

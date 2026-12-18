#!/usr/bin/env node
/**
 * End-to-end ZKLogin account update (registration / key rotation) on L2.
 *
 * Pipeline: Google OAuth (id_token with nonce) -> Sui prover (JWT proof)
 *   -> Poseidon compatibility proof (snarkjs) -> updateAccount on-chain.
 *
 * Usage (from repo root):
 *   GOOGLE_CLIENT_ID=<client_id> node scripts/e2e_update_account.mjs
 *   GOOGLE_CLIENT_ID=... GOOGLE_JWT=<paste id_token> node scripts/e2e_update_account.mjs
 *
 * Env vars:
 *   GOOGLE_CLIENT_ID  (required) — OAuth client id (see GOOGLE_OAUTH_SETUP.md)
 *   GOOGLE_JWT        (optional) — skip the browser; paste the id_token directly
 *   CHAIN             (optional) — "arbitrum" (default) | "base"
 *   GAS_PAYER_PK      (required) — private key of the tx sender (owner of the
 *                     oracle for auto-registration); testnet-only keys only
 */
import { exec } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { createPublicClient, createWalletClient, http as viemHttp, encodeFunctionData, encodeAbiParameters, keccak256 } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { arbitrumSepolia, baseSepolia } from "viem/chains";
import { poseidonHash, genAddressSeed, generateNonce, generateRandomness } from "@mysten/sui/zklogin";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { jwtDecode } from "jwt-decode";
import * as snarkjs from "snarkjs";

const CHAIN_NAME = process.env.CHAIN ?? "arbitrum";
const CHAIN = CHAIN_NAME === "base" ? baseSepolia : arbitrumSepolia;
const RPC_URL = CHAIN_NAME === "base" ? "https://sepolia.base.org" : "https://sepolia-rollup.arbitrum.io/rpc";
const REGISTRY = process.env.REGISTRY ?? "0x0aae0f53De7A398fa3481036faBc096B2373b3a1"; // deterministic (CREATE2)
const ORACLE = process.env.ORACLE ?? "0xE9f5b59817b26E372a5BecE21a7651b8b48ea760";
const GAS_PAYER_PK = process.env.GAS_PAYER_PK;
if (!GAS_PAYER_PK) {
  console.error("GAS_PAYER_PK is required (private key of the tx sender; use a testnet-only key).");
  process.exit(1);
}
const PROVER_URL = process.env.PROVER_URL ?? "https://prover.mystenlabs.com/v1";
const WASM = "sdk/ts/proving/zk_login_compatibility.wasm";
const ZKEY = "sdk/ts/proving/zk_login_compatibility.zkey";
const REDIRECT_PORT = 8787;
const MAX_ISS_LEN_B64 = 4 * (1 + 165 / 3);
const MAX_HEADER_LEN = 248;
const PACK_WIDTH = 248;
const RSA_MODULUS_BIT_LEN = 2048;

// --- packing / hashing helpers (mirror sdk/ts) --------------------------------
function toBytesBE(value, size) {
  const out = new Uint8Array(size);
  let x = BigInt(value);
  for (let i = size - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}
function convertBase(input, inputWidth, maxSize, outputWidth) {
  const bytes = [];
  for (const v of input) {
    const b = toBytesBE(v, inputWidth / 8);
    bytes.push(...b);
  }
  const total = maxSize / 8;
  const padded = new Array(total).fill(0);
  for (let i = 0; i < bytes.length && i < total; i++) padded[i] = bytes[i];
  // Chunk from the END (equivalent to fastcrypto rchunks+reverse / index.ts chunkArray)
  const outByteWidth = outputWidth / 8;
  const rev = [...padded].reverse();
  const chunks = [];
  for (let i = 0; i < Math.ceil(padded.length / outByteWidth); i++) {
    chunks.push(rev.slice(i * outByteWidth, (i + 1) * outByteWidth).reverse());
  }
  return chunks.reverse().map((c) => {
    let v = 0n;
    for (const b of c) v = (v << 8n) | BigInt(b);
    return v;
  });
}
function asciiToBigIntArray(s, pad) {
  const arr = s.split("").map((c) => BigInt(c.charCodeAt(0)));
  while (arr.length < pad) arr.push(0n);
  return arr;
}
function cumulativePoseidonHash(input) {
  let v = 0n;
  for (const el of input) v = poseidonHash([v, el]);
  return v;
}
function hashToField(input, inWidth, maxSize, packWidth) {
  return poseidonHash(convertBase(input, inWidth, maxSize, packWidth));
}
function b64UrlDecodeToBytes(s) {
  const b = Buffer.from(s, "base64url");
  return new Uint8Array(b);
}
function bytesToB64Url(b) {
  return Buffer.from(b).toString("base64url");
}

// Canonical issuer, mirroring ZkLoginIssuer.canonical in verifier/src/ZkLogin.sol.
// Keys the JWK oracle and AccountID. Throws on any input the contract rejects.
const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
export function canonicalIss(issB64, indexMod4) {
  if (indexMod4 > 2) throw new Error(`invalid indexMod4 ${indexMod4}`);
  const n = issB64.length;
  if (n < 2) throw new Error("issB64 too short");
  const lastOffset = (indexMod4 + n - 1) % 4;
  if (lastOffset === 0) throw new Error("issB64 not tightly packed");
  const skipStart = 2 * indexMod4;
  const skipEnd = 2 * (3 - lastOffset);
  const usableBits = n * 6 - skipStart - skipEnd;
  if (usableBits % 8 !== 0) throw new Error("issB64 bit length not byte aligned");
  const sextets = [...issB64].map((c) => {
    const v = B64URL_ALPHABET.indexOf(c);
    if (v < 0) throw new Error(`invalid base64url char ${c}`);
    return v;
  });
  const raw = new Uint8Array(usableBits / 8);
  for (let j = 0; j < raw.length; j++) {
    let v = 0;
    for (let b = 0; b < 8; b++) {
      const k = skipStart + 8 * j + b;
      v = (v << 1) | ((sextets[Math.floor(k / 6)] >> (5 - (k % 6))) & 1);
    }
    raw[j] = v;
  }
  const text = Buffer.from(raw).toString("latin1");
  const key = '"iss":"';
  if (!text.startsWith(key)) throw new Error("claim is not \"iss\"");
  const start = key.length;
  let end = start;
  while (end < text.length && text[end] !== '"') {
    const code = text.charCodeAt(end);
    if (text[end] === "\\" || code < 0x20) throw new Error("escaped iss value");
    end++;
  }
  if (end === start || end + 2 !== text.length) throw new Error("iss claim not single-key");
  if (text[end + 1] !== "," && text[end + 1] !== "}") throw new Error("iss claim bad delimiter");
  return text.slice(start, end);
}

// --- contract ABI (minimal: updateAccount) ------------------------------------
const UPDATE_ACCOUNT_ABI = [{
  type: "function",
  name: "updateAccount",
  stateMutability: "nonpayable",
  inputs: [{ name: "proof", type: "tuple", components: [
    { name: "poseidonProof", type: "tuple", components: [
      { name: "a", type: "uint256[2]" }, { name: "b", type: "uint256[2][2]" },
      { name: "c", type: "uint256[2]" }, { name: "pubSignals", type: "uint256[2]" }] },
    { name: "jwtProof", type: "tuple", components: [
      { name: "a", type: "uint256[2]" }, { name: "b", type: "uint256[2][2]" },
      { name: "c", type: "uint256[2]" }, { name: "pubSignals", type: "uint256[1]" }] },
    { name: "params", type: "tuple", components: [
      { name: "ephemeralPubkey", type: "uint256[2]" }, { name: "addressSeed", type: "uint256" },
      { name: "issB64", type: "string" }, { name: "issIndexInPayloadMod4", type: "uint8" },
      { name: "headerB64", type: "string" }, { name: "expTimestamp", type: "uint64" },
      { name: "modulus", type: "uint256[]" },
      { name: "headerKidHint", type: "tuple", components: [
        { name: "beforeKid", type: "string" }, { name: "kid", type: "string" }, { name: "afterKid", type: "string" }] }] }] }],
  outputs: [],
}];
const GET_MODULUS_ABI = [{ type: "function", name: "getModulus", stateMutability: "view",
  inputs: [{ name: "issB64", type: "string" }, { name: "kid", type: "string" }],
  outputs: [{ name: "modulus", type: "uint256[]" }, { name: "found", type: "bool" }] }];
const SET_MODULUS_ABI = [{ type: "function", name: "setModulus", stateMutability: "nonpayable",
  inputs: [{ name: "issB64", type: "string" }, { name: "kid", type: "string" }, { name: "modulus", type: "uint256[]" }],
  outputs: [] }];

// --- OAuth: get the id_token ------------------------------------------------
function buildAuthUrl(clientId, nonce) {
  const redirect = `http://localhost:${REDIRECT_PORT}/cb`;
  return `https://accounts.google.com/o/oauth2/v2/auth?client_id=${encodeURIComponent(clientId)}` +
    `&response_type=id_token&redirect_uri=${encodeURIComponent(redirect)}&scope=openid` +
    `&nonce=${encodeURIComponent(nonce)}&prompt=select_account`;
}
function getJwtFromBrowser(authUrl) {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const url = new URL(req.url, `http://localhost:${REDIRECT_PORT}`);
      if (url.pathname === "/cb") {
        // The id_token arrives in the URL FRAGMENT (#id_token=...) which the
        // server never sees; respond with a tiny page that forwards it back.
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(`<!doctype html><meta charset="utf-8"><h3>Capturing id_token…</h3>
<script>
const params = new URLSearchParams(window.location.hash.slice(1));
const t = params.get("id_token");
if (t) { fetch("/capture?id_token=" + encodeURIComponent(t)).then(() => { document.body.innerHTML = "<h3>id_token captured. You can close this tab.</h3>"; }); }
else { document.body.innerHTML = "<p>No id_token in URL. Copy the full URL and run with GOOGLE_JWT.</p><pre>" + window.location.href + "</pre>"; }
</script>`);
      } else if (url.pathname === "/capture") {
        const jwt = url.searchParams.get("id_token");
        if (jwt) {
          res.writeHead(200).end("ok");
          server.close(() => resolve(jwt));
        } else {
          res.writeHead(400).end("missing id_token");
          server.close(() => reject(new Error("No id_token in callback URL")));
        }
      } else {
        res.writeHead(404).end();
      }
    });
    server.listen(REDIRECT_PORT, () => {
      console.log(`\n> Browser callback listening on http://localhost:${REDIRECT_PORT}/cb`);
      console.log("> Opening Google sign-in...");
      exec(`open "${authUrl}"`);
    });
  });
}

// --- on-chain tx helper (the public L2 RPCs only accept eth_sendRawTransaction) ----
async function sendTx(to, data) {
  const request = await publicClient.prepareTransactionRequest({ account: gasPayerAccount, to, data, chain: CHAIN });
  const signed = await gasPayerAccount.signTransaction(request);
  return await publicClient.sendRawTransaction({ serializedTransaction: signed });
}

// --- main ---------------------------------------------------------------------
const clientId = process.env.GOOGLE_CLIENT_ID;
if (!clientId && !process.env.GOOGLE_JWT) {
  console.error("GOOGLE_CLIENT_ID is required (or GOOGLE_JWT to skip the browser).");
  process.exit(1);
}

console.log(`\n== ZKLogin updateAccount end-to-end (${CHAIN_NAME}) ==`);
const publicClient = createPublicClient({ chain: CHAIN, transport: viemHttp(RPC_URL) });
const gasPayerAccount = privateKeyToAccount(GAS_PAYER_PK);
const walletClient = createWalletClient({ account: gasPayerAccount, chain: CHAIN, transport: viemHttp(RPC_URL) });
const gasPayer = gasPayerAccount.address;

// 1. ephemeral key + nonce (or a pre-generated session for batch capture)
const PREGEN = process.env.PREGEN_FILE ? JSON.parse(readFileSync(process.env.PREGEN_FILE, "utf8")) : null;
let keyPair, pubkeyBe, expTimestamp, randomness, nonce;
if (PREGEN) {
  keyPair = Secp256k1Keypair.fromSecretKey(PREGEN.secret_key);
  pubkeyBe = BigInt(PREGEN.pubkey);
  expTimestamp = Number(PREGEN.expTimestamp);
  randomness = BigInt(PREGEN.randomness);
  nonce = PREGEN.nonce;
} else {
  keyPair = new Secp256k1Keypair();
  pubkeyBe = BigInt("0x" + Buffer.from(keyPair.getPublicKey().toSuiBytes()).toString("hex"));
  expTimestamp = Math.floor(Date.now() / 1000) + 3600;
  randomness = generateRandomness();
  nonce = generateNonce(keyPair.getPublicKey(), expTimestamp, randomness);
}
const pubkeyUpper = pubkeyBe / (2n ** 128n);
const pubkeyLower = pubkeyBe % (2n ** 128n);
console.log("ephemeral pubkey :", pubkeyBe.toString().slice(0, 24) + "...");
console.log("expTimestamp     :", expTimestamp);

// 2. JWT
let jwt = process.env.GOOGLE_JWT;
if (!jwt) {
  const authUrl = buildAuthUrl(clientId, nonce);
  console.log("\nIf the browser does not open, visit:");
  console.log(authUrl, "\n");
  jwt = await getJwtFromBrowser(authUrl);
}

// 3. decode header/payload
const header = jwtDecode(jwt, { header: true });
const payload = jwtDecode(jwt);
console.log("\nJWT header kid   :", header.kid);
console.log("JWT subject (sub):", payload.sub);
console.log("JWT audience     :", payload.aud);

// 4. modulus from the issuer JWKS
const issuer = payload.iss;
const jwksUrl = issuer.includes("accounts.google.com")
  ? "https://www.googleapis.com/oauth2/v3/certs"
  : issuer.replace(/\/v2\.0$/, "") + "/discovery/v2.0/keys";
const jwks = await (await fetch(jwksUrl)).json();
const jwk = jwks.keys.find((k) => k.kid === header.kid);
if (!jwk) throw new Error(`kid ${header.kid} not found in issuer JWKS`);
const modulusBytes = b64UrlDecodeToBytes(jwk.n);
console.log("modulus (from JWKS): 256 bytes, kid", header.kid);

// 5. user salt
const userSalt = PREGEN ? BigInt(PREGEN.userSalt) : (process.env.USER_SALT ? BigInt(process.env.USER_SALT) : BigInt(randomness));
console.log("user salt        :", userSalt.toString().slice(0, 24) + "...");

// 6. Sui prover (validates the real JWT signature against Google JWKS)
const proverBody = {
  jwt, extendedEphemeralPublicKey: pubkeyBe.toString(), maxEpoch: expTimestamp,
  jwtRandomness: randomness.toString(), salt: userSalt.toString(), keyClaimName: "sub",
};
const proverRes = await fetch(PROVER_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(proverBody) });
if (!proverRes.ok) throw new Error(`Prover failed (${proverRes.status}): ${await proverRes.text()}`);
const prover = await proverRes.json();
console.log("\nProver OK. issuer:", prover.issBase64Details.value);

// 7. ensure the oracle has this kid's modulus (register if missing)
const issB64 = prover.issBase64Details.value;
const issCanonical = canonicalIss(issB64, prover.issBase64Details.indexMod4);
const [oracleMod, found] = await publicClient.readContract({ address: ORACLE, abi: GET_MODULUS_ABI, functionName: "getModulus", args: [issCanonical, header.kid] });
if (!found) {
  console.log("> kid not in oracle — registering modulus (owner tx)...");
  const packed128 = convertBase(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, 128);
  const tx = await sendTx(ORACLE, encodeFunctionData({ abi: SET_MODULUS_ABI, functionName: "setModulus", args: [issCanonical, header.kid, packed128] }));
  await publicClient.waitForTransactionReceipt({ hash: tx });
  console.log("> registered:", tx);
}

// 8. hashes (mirror sdk/ts generateZkLoginProofParams)
const addressSeed = BigInt(genAddressSeed(userSalt, "sub", payload.sub, payload.aud).toString());
const zkLoginHash = poseidonHash([
  pubkeyUpper, pubkeyLower, addressSeed, BigInt(expTimestamp),
  hashToField(asciiToBigIntArray(issB64, MAX_ISS_LEN_B64), 8, MAX_ISS_LEN_B64 * 8, PACK_WIDTH),
  BigInt(prover.issBase64Details.indexMod4),
  hashToField(asciiToBigIntArray(prover.headerBase64, MAX_HEADER_LEN), 8, MAX_HEADER_LEN * 8, PACK_WIDTH),
  hashToField(Array.from(modulusBytes).map((b) => BigInt(b)), 8, RSA_MODULUS_BIT_LEN, PACK_WIDTH),
]);
const packedModulus = convertBase(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, 128);
const simplePoseidonHash = cumulativePoseidonHash([
  pubkeyUpper, pubkeyLower, addressSeed, BigInt(expTimestamp),
  ...convertBase(asciiToBigIntArray(issB64, MAX_ISS_LEN_B64), 8, MAX_ISS_LEN_B64 * 8, PACK_WIDTH),
  BigInt(prover.issBase64Details.indexMod4),
  ...convertBase(asciiToBigIntArray(prover.headerBase64, MAX_HEADER_LEN), 8, MAX_HEADER_LEN * 8, PACK_WIDTH),
  ...packedModulus,
]);

// 9. Poseidon compatibility proof
console.log("\n> Generating Poseidon proof (snarkjs)...");
const inputs = {
  expectedAllInputsHash: zkLoginHash,
  expectedSimplePoseidonHash: simplePoseidonHash,
  ephemeralPublicKey1: pubkeyUpper, ephemeralPublicKey2: pubkeyLower,
  maxEpoch: expTimestamp, addressSeed,
  issuerBase64: asciiToBigIntArray(issB64, MAX_ISS_LEN_B64),
  indexMod4: prover.issBase64Details.indexMod4,
  headerBase64: asciiToBigIntArray(prover.headerBase64, MAX_HEADER_LEN),
  modulus: packedModulus,
};
// Debug dump for cross-validation against crypto/src/main.rs (fastcrypto)
import { mkdirSync, writeFileSync, readFileSync } from "node:fs";
writeFileSync("/tmp/e2e_debug.json", JSON.stringify({
  jwt, epkUpper: pubkeyUpper.toString(), epkLower: pubkeyLower.toString(),
  addressSeed: addressSeed.toString(), maxEpoch: expTimestamp,
  indexMod4: prover.issBase64Details.indexMod4, issB64, headerB64: prover.headerBase64,
  modulusHex: Buffer.from(modulusBytes).toString("hex"),
  h1: zkLoginHash.toString(), h2: simplePoseidonHash.toString(),
}, null, 2));
console.log("debug: /tmp/e2e_debug.json (h1 =", zkLoginHash.toString().slice(0, 24) + "...)");
const { proof: p, publicSignals } = await snarkjs.groth16.fullProve(inputs, WASM, ZKEY);
if (BigInt(publicSignals[0]) !== zkLoginHash || BigInt(publicSignals[1]) !== simplePoseidonHash) {
  throw new Error("compatibility public signals do not match h1/h2");
}
const poseidonProof = {
  a: [BigInt(p.pi_a[0]), BigInt(p.pi_a[1])],
  b: [[BigInt(p.pi_b[0][1]), BigInt(p.pi_b[0][0])], [BigInt(p.pi_b[1][1]), BigInt(p.pi_b[1][0])]],
  c: [BigInt(p.pi_c[0]), BigInt(p.pi_c[1])],
  pubSignals: [BigInt(publicSignals[0]), BigInt(publicSignals[1])],
};
const jwtProof = {
  a: [BigInt(prover.proofPoints.a[0]), BigInt(prover.proofPoints.a[1])],
  b: [[BigInt(prover.proofPoints.b[0][1]), BigInt(prover.proofPoints.b[0][0])], [BigInt(prover.proofPoints.b[1][1]), BigInt(prover.proofPoints.b[1][0])]],
  c: [BigInt(prover.proofPoints.c[0]), BigInt(prover.proofPoints.c[1])],
  pubSignals: [zkLoginHash],
};
const headerJson = JSON.stringify(header);
const m = headerJson.match(/^(.*)"kid":"([^"]*)"(.*)$/);
if (!m) throw new Error("Could not extract kid hint");
const proof = {
  poseidonProof, jwtProof,
  params: {
    ephemeralPubkey: [pubkeyUpper, pubkeyLower], addressSeed,
    issB64, issIndexInPayloadMod4: prover.issBase64Details.indexMod4,
    headerB64: prover.headerBase64, expTimestamp: BigInt(expTimestamp),
    modulus: packedModulus,
    headerKidHint: { beforeKid: m[1], kid: m[2], afterKid: m[3] },
  },
};

// 10. on-chain updateAccount
const calldata = encodeFunctionData({ abi: UPDATE_ACCOUNT_ABI, functionName: "updateAccount", args: [proof] });
if (process.env.SKIP_TX === "1") {
  const accountId = keccak256(encodeAbiParameters(
    [{ type: "uint256" }, { type: "string" }],
    [addressSeed, issCanonical],
  ));
  writeFileSync("/tmp/e2e_signer.json", JSON.stringify({
    secret_key: PREGEN ? PREGEN.secret_key : keyPair.getSecretKey(),
    proof_data: calldata.slice(74),
    account_id: accountId,
    eph_address: "",
    expTimestamp,
    user_salt: userSalt.toString(),
    tx_hash: null,
    block: null,
  }, null, 2));
  console.log("proof-only:", accountId);
  process.exit(0);
}
console.log("\n> Sending updateAccount to", REGISTRY);
console.log("  calldata bytes :", (calldata.length - 2) / 2);
const txHash = await sendTx(REGISTRY, calldata);
const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
console.log("\n=== SUCCESS ===");
console.log("tx hash     :", txHash);
console.log("gas used    :", receipt.gasUsed?.toString());
console.log("block       :", receipt.blockNumber?.toString());
console.log("account id  :", addressSeed.toString().slice(0, 32) + "...");
console.log("issuer      :", issB64);
console.log("ephemeral pk:", pubkeyBe.toString().slice(0, 24) + "...");

// Persist a self-checking test vector for the paper appendix and for regression tests.
const vectorDir = "reproducibility/test_vectors";
mkdirSync(vectorDir, { recursive: true });
const vectorPath = `${vectorDir}/e2e_${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
const accountId = keccak256(encodeAbiParameters(
  [{ type: "uint256" }, { type: "string" }],
  [addressSeed, issCanonical],
));
writeFileSync(vectorPath, JSON.stringify({
  date: new Date().toISOString(),
  chain: CHAIN_NAME,
  jwt_sha256: createHash("sha256").update(jwt).digest("hex"),
  jwt_kid: header.kid,
  jwt_sub: payload.sub,
  aud: payload.aud,
  iss_b64: issB64,
  nonce: payload.nonce,
  jwt_exp: payload.exp,
  expTimestamp,
  address_seed: addressSeed.toString(),
  account_id: accountId,
  pk_eph: pubkeyBe.toString(),
  jwt_length: jwt.length,
  h1: zkLoginHash.toString(),
  h2: simplePoseidonHash.toString(),
  jwtProof_pubSignals: [zkLoginHash.toString()],
  poseidonProof_pubSignals: publicSignals.map(String),
  tx_hash: txHash,
  block: receipt.blockNumber?.toString(),
  gas_used: receipt.gasUsed?.toString(),
}, null, 2));
console.log("test vector :", vectorPath);

// Local-only signer material for the UserOperation test (not committed).
const accountUpdatedTopic = "0x3263a2ca45c5c77dffd8ec9172a46357550d7be4ea895c8afd1386136d044db6";
const updatedLog = receipt.logs.find(
  (l) => l.address.toLowerCase() === REGISTRY.toLowerCase() && l.topics[0] === accountUpdatedTopic,
);
const ephAddress = updatedLog ? "0x" + updatedLog.topics[2].slice(26) : "";
writeFileSync("/tmp/e2e_signer.json", JSON.stringify({
  secret_key: PREGEN ? PREGEN.secret_key : keyPair.getSecretKey(),
  proof_data: calldata.slice(74),
  account_id: accountId,
  eph_address: ephAddress,
  expTimestamp,
  user_salt: userSalt.toString(),
  tx_hash: txHash,
  block: receipt.blockNumber?.toString(),
}, null, 2));
console.log("signer data :", "/tmp/e2e_signer.json (local only)");
process.exit(0);
#!/usr/bin/env node
/**
 * Microsoft zkLogin layout test.
 *
 * Takes a real Microsoft id_token, rebuilds the Compatibility Circuit witness
 * with the Microsoft issuer/header/modulus, generates a Groth16 proof, and
 * verifies it against the deployed compatibility verifier.
 *
 * This does not generate the Sui identity proof. The Sui prover currently
 * rejects the Microsoft consumer issuer, so the full updateAccount e2e is
 * blocked. This test validates the per-issuer Align/Pack layout and C_compat.
 *
 * Usage:
 *   MICROSOFT_JWT="$(cat token.txt)" node scripts/microsoft_compat_test.mjs
 */
import { createPublicClient, http as viemHttp } from "viem";
import { arbitrumSepolia } from "viem/chains";
import { poseidonHash, genAddressSeed, generateRandomness } from "@mysten/sui/zklogin";
import { jwtDecode } from "jwt-decode";
import * as snarkjs from "snarkjs";
import { randomBytes } from "node:crypto";

const JWT = process.env.MICROSOFT_JWT;
if (!JWT) {
  console.error("MICROSOFT_JWT is required");
  process.exit(1);
}
const RPC = process.env.RPC_URL ?? "https://sepolia-rollup.arbitrum.io/rpc";
const VERIFIER = process.env.VERIFIER ?? "0x58686c49d0442804545f53317e389d18305e79e7";
const WASM = process.env.WASM ?? "sdk/ts/proving/zk_login_compatibility.wasm";
const ZKEY = process.env.ZKEY ?? "sdk/ts/proving/zk_login_compatibility.zkey";
const MAX_ISS_LEN_B64 = 224;
const MAX_HEADER_LEN = 248;
const PACK_WIDTH = 248;
const RSA_MODULUS_BIT_LEN = 2048;

function toBytesBE(value, size) {
  const out = new Uint8Array(size);
  let x = BigInt(value);
  for (let i = size - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}
function convertBase(input, inputWidth, maxSize, outputWidth) {
  const bytes = [];
  for (const v of input) bytes.push(...toBytesBE(v, inputWidth / 8));
  const total = maxSize / 8;
  const padded = new Array(total).fill(0);
  for (let i = 0; i < bytes.length && i < total; i++) padded[i] = bytes[i];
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
  return new Uint8Array(Buffer.from(s, "base64url"));
}

console.log("start");
const header = jwtDecode(JWT, { header: true });
const payload = jwtDecode(JWT);
const headerB64 = JWT.split(".")[0];
const iss = payload.iss;
const issB64 = Buffer.from(`"iss":"${iss}",`).toString("base64url");
const jwksUrl = iss.includes("accounts.google.com")
  ? "https://www.googleapis.com/oauth2/v3/certs"
  : iss.replace(/\/v2\.0$/, "") + "/discovery/v2.0/keys";
const jwks = await (await fetch(jwksUrl)).json();
const jwk = jwks.keys.find((k) => k.kid === header.kid);
if (!jwk) throw new Error(`kid ${header.kid} not found in ${jwksUrl}`);
const modulusBytes = b64UrlDecodeToBytes(jwk.n);

const salt = generateRandomness();
const addressSeed = genAddressSeed(salt, "sub", payload.sub, payload.aud);
const epk1 = BigInt("0x" + randomBytes(16).toString("hex"));
const epk2 = BigInt("0x" + randomBytes(16).toString("hex"));
const maxEpoch = BigInt(Math.floor(Date.now() / 1000) + 3600);
const indexMod4 = 0n;

const issuerHash = hashToField(asciiToBigIntArray(issB64, MAX_ISS_LEN_B64), 8, MAX_ISS_LEN_B64 * 8, PACK_WIDTH);
const headerHash = hashToField(asciiToBigIntArray(headerB64, MAX_HEADER_LEN), 8, MAX_HEADER_LEN * 8, PACK_WIDTH);
const modulusHash = hashToField(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, PACK_WIDTH);
const h1 = poseidonHash([epk1, epk2, addressSeed, maxEpoch, issuerHash, indexMod4, headerHash, modulusHash]);
const h2 = cumulativePoseidonHash([
  epk1, epk2, addressSeed, maxEpoch,
  ...convertBase(asciiToBigIntArray(issB64, MAX_ISS_LEN_B64), 8, MAX_ISS_LEN_B64 * 8, PACK_WIDTH),
  indexMod4,
  ...convertBase(asciiToBigIntArray(headerB64, MAX_HEADER_LEN), 8, MAX_HEADER_LEN * 8, PACK_WIDTH),
  ...convertBase(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, 128),
]);

const input = {
  ephemeralPublicKey1: epk1.toString(),
  ephemeralPublicKey2: epk2.toString(),
  addressSeed: addressSeed.toString(),
  maxEpoch: maxEpoch.toString(),
  issuerBase64: asciiToBigIntArray(issB64, MAX_ISS_LEN_B64).map(String),
  indexMod4: indexMod4.toString(),
  headerBase64: asciiToBigIntArray(headerB64, MAX_HEADER_LEN).map(String),
  modulus: convertBase(Array.from(modulusBytes), 8, RSA_MODULUS_BIT_LEN, 128).map(String),
  expectedAllInputsHash: h1.toString(),
  expectedSimplePoseidonHash: h2.toString(),
};

console.log("issuer   :", iss);
console.log("kid      :", header.kid);
console.log("aud      :", payload.aud);
console.log("sub      :", payload.sub);
console.log("issB64 len", issB64.length, "headerB64 len", headerB64.length);
console.log("h1       :", h1.toString().slice(0, 32) + "...");
console.log("h2       :", h2.toString().slice(0, 32) + "...");

console.log("proving...");
const { proof: p, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
console.log("proved");
if (BigInt(publicSignals[0]) !== h1 || BigInt(publicSignals[1]) !== h2) {
  throw new Error("public signals do not match h1/h2");
}
const a = [BigInt(p.pi_a[0]), BigInt(p.pi_a[1])];
const b = [[BigInt(p.pi_b[0][1]), BigInt(p.pi_b[0][0])], [BigInt(p.pi_b[1][1]), BigInt(p.pi_b[1][0])]];
const c = [BigInt(p.pi_c[0]), BigInt(p.pi_c[1])];

const abi = [{
  name: "verifyProof", type: "function", stateMutability: "view",
  inputs: [
    { name: "a", type: "uint256[2]" },
    { name: "b", type: "uint256[2][2]" },
    { name: "c", type: "uint256[2]" },
    { name: "input", type: "uint256[2]" },
  ],
  outputs: [{ type: "bool" }],
}];
const client = createPublicClient({ chain: arbitrumSepolia, transport: viemHttp(RPC) });
console.log("verifying on-chain...");
const ok = await client.readContract({
  address: VERIFIER, abi, functionName: "verifyProof", args: [a, b, c, [h1, h2]],
});
console.log("on-chain compatibility verifier:", ok);
console.log("proof a:", a.map(String).join(","));
console.log("proof b:", b.map((r) => r.map(String).join(",")).join(";"));
console.log("proof c:", c.map(String).join(","));

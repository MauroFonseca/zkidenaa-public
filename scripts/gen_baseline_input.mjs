#!/usr/bin/env node
// Generate a witness input for the representative single-circuit baseline.
// The circuit verifies a test RSA-2048/SHA-256 JWT and computes h1/h2.
import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, randomBytes, createHash, constants } from "node:crypto";
import { writeFileSync } from "node:fs";

const HEADER_LEN = 36;
const PAYLOAD_LEN = 556;
const MAX_ISS_LEN_B64 = 224;
const MAX_HEADER_LEN = 248;

function b64url(buf) { return Buffer.from(buf).toString("base64url"); }
function bigintToArray(n, k, x) {
  let mod = 1n << BigInt(n);
  const out = [];
  for (let i = 0; i < k; i++) { out.push((x % mod).toString()); x /= mod; }
  return out;
}
function bytesToBigInt(buf) { return BigInt("0x" + Buffer.from(buf).toString("hex")); }
function asciiPadded(s, n) {
  const a = Array.from(Buffer.from(s, "ascii"));
  while (a.length < n) a.push(0);
  return a.slice(0, n);
}

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const headerJson = '{"alg":"RS256","typ":"JWT"}';
const headerB64 = b64url(headerJson);
if (headerB64.length !== HEADER_LEN) throw new Error(`header b64 length ${headerB64.length}`);

let payloadB64 = "";
let payloadJson = "";
for (let padLen = 0; padLen < 2000; padLen++) {
  const obj = {
    iss: "https://accounts.google.com",
    aud: "test-client",
    sub: "1234567890",
    nonce: "test-nonce",
    exp: 1893456000,
    pad: "x".repeat(padLen),
  };
  payloadJson = JSON.stringify(obj);
  payloadB64 = b64url(payloadJson);
  if (payloadB64.length === PAYLOAD_LEN) break;
}
if (payloadB64.length !== PAYLOAD_LEN) throw new Error(`payload b64 length ${payloadB64.length}`);

const msg = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
const signature = cryptoSign("sha256", msg, { key: privateKey, padding: constants.RSA_PKCS1_PADDING });
const sigOk = cryptoVerify("sha256", msg, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, signature);
console.log("pkcs1 verify", sigOk);
const jwk = publicKey.export({ format: "jwk" });
const modulusBytes = Buffer.from(jwk.n, "base64url");
const modulus = bytesToBigInt(modulusBytes);
const sig = bytesToBigInt(signature);

const issuerB64 = b64url('"iss":"https://accounts.google.com",');
const epk1 = bytesToBigInt(randomBytes(16));
const epk2 = bytesToBigInt(randomBytes(16));
const addressSeed = bytesToBigInt(randomBytes(16));
const maxEpoch = 1893456000n;

const input = {
  jwtHeader: Array.from(Buffer.from(headerB64, "ascii")),
  jwtPayload: Array.from(Buffer.from(payloadB64, "ascii")),
  sign: bigintToArray(64, 32, sig),
  modulus64: bigintToArray(64, 32, modulus),
  ephemeralPublicKey1: epk1.toString(),
  ephemeralPublicKey2: epk2.toString(),
  addressSeed: addressSeed.toString(),
  maxEpoch: maxEpoch.toString(),
  issuerBase64: asciiPadded(issuerB64, MAX_ISS_LEN_B64),
  indexMod4: 0,
  headerBase64: asciiPadded(headerB64, MAX_HEADER_LEN),
};

writeFileSync("/tmp/baseline_input.json", JSON.stringify(input, null, 2));
console.log("headerB64 length", headerB64.length);
console.log("payloadB64 length", payloadB64.length);
console.log("signed message length", msg.length);
console.log("sha256", createHash("sha256").update(msg).digest("hex"));
console.log("signature bytes", signature.length);
console.log("modulus bytes", modulusBytes.length);
console.log("issuerB64", issuerB64, "length", issuerB64.length);
console.log("input written to /tmp/baseline_input.json");

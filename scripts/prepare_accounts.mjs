#!/usr/bin/env node
/**
 * Pre-generates N OAuth sessions (ephemeral key, randomness, expiry, nonce,
 * per-account salt) and prints one Google authorization URL per account.
 * After the user pastes the redirect URLs, run e2e_update_account.mjs with
 * PREGEN_FILE=<session json> and GOOGLE_JWT=<matching id_token>.
 *
 * Usage: GOOGLE_CLIENT_ID=... OUT=/tmp/campaign_sessions.json N=5 node scripts/prepare_accounts.mjs
 */
import { writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { generateNonce, generateRandomness } from "@mysten/sui/zklogin";

const clientId = process.env.GOOGLE_CLIENT_ID;
if (!clientId) { console.error("GOOGLE_CLIENT_ID required"); process.exit(1); }
const N = Number(process.env.N ?? 5);
const OUT = process.env.OUT ?? "/tmp/campaign_sessions.json";
const LIFETIME = Number(process.env.EXP_SECONDS ?? 7200);
const redirect = "http://localhost:8787/cb";
const sessions = [];
for (let i = 0; i < N; i++) {
  const kp = new Secp256k1Keypair();
  const pubkey = BigInt("0x" + Buffer.from(kp.getPublicKey().toSuiBytes()).toString("hex")).toString();
  const randomness = generateRandomness();
  const expTimestamp = Math.floor(Date.now() / 1000) + LIFETIME;
  const nonce = generateNonce(kp.getPublicKey(), expTimestamp, randomness);
  const userSalt = BigInt("0x" + randomBytes(16).toString("hex")).toString();
  const url = "https://accounts.google.com/o/oauth2/v2/auth?" +
    `client_id=${encodeURIComponent(clientId)}` +
    `&response_type=id_token&redirect_uri=${encodeURIComponent(redirect)}` +
    `&scope=openid&nonce=${encodeURIComponent(nonce)}` +
    `&state=acct${i + 1}&prompt=select_account`;
  sessions.push({
    label: `account_${i + 1}`, secret_key: kp.getSecretKey(), pubkey,
    expTimestamp, randomness: randomness.toString(), nonce, userSalt, url,
  });
}
writeFileSync(OUT, JSON.stringify(sessions, null, 2));
for (const s of sessions) {
  console.log(`\n== ${s.label} (nonce=${s.nonce}) ==\n${s.url}`);
}
console.log(`\nSaved sessions to ${OUT}`);

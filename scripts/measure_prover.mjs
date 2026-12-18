#!/usr/bin/env node
/**
 * Measures the prover round-trip (Identity proof delegation) with a real JWT.
 * Usage: GOOGLE_JWT=<id_token> node scripts/measure_prover.mjs [n=5]
 */
import { readFileSync, existsSync } from "node:fs";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";

// Reuse the capture parameters (jwt, ephemeral key, randomness) so the nonce
// embedded in the JWT matches the one the prover recomputes per request.
const paramsFile = process.env.JWT_PARAMS ?? "/tmp/zkidenaa_jwt_params.json";
if (!existsSync(paramsFile)) { console.error(`params file not found: ${paramsFile}`); process.exit(1); }
const P = JSON.parse(readFileSync(paramsFile, "utf8"));
const jwt = P.jwt;
const N = Number(process.argv[2] ?? 5);
const PROVER = process.env.PROVER_URL ?? "https://prover-dev.mystenlabs.com/v1";

(async () => {
  const pubkeyBe = BigInt("0x" + P.pubkey);
  const times = [];
  for (let i = 0; i < N; i++) {
    const t0 = process.hrtime.bigint();
    const res = await fetch(PROVER, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jwt,
        extendedEphemeralPublicKey: pubkeyBe.toString(),
        maxEpoch: P.expTimestamp,
        jwtRandomness: P.randomness,
        salt: "1234567890",
        keyClaimName: "sub",
      }),
    });
    const dt = Number(process.hrtime.bigint() - t0) / 1e9;
    if (!res.ok) { console.error(`request ${i + 1} failed (${res.status}): ${(await res.text()).slice(0, 120)}`); continue; }
    times.push(dt);
    console.log(`prover ${i + 1}: ${dt.toFixed(3)} s`);
  }
  if (times.length) {
    const mean = times.reduce((a, b) => a + b, 0) / times.length;
    console.log(`média: ${mean.toFixed(3)} s | n=${times.length} | ${PROVER}`);
  }
})();
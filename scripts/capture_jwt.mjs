#!/usr/bin/env node
/**
 * Captures a Google id_token (browser login) and saves it to /tmp/zkidenaa_jwt.txt
 * for the prover latency measurement (measure_prover.mjs).
 * Usage: GOOGLE_CLIENT_ID=<id> node scripts/capture_jwt.mjs
 */
import { exec } from "node:child_process";
import { createServer } from "node:http";
import { writeFileSync } from "node:fs";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { generateNonce, generateRandomness } from "@mysten/sui/zklogin";

const PORT = 8787;
const clientId = process.env.GOOGLE_CLIENT_ID;
if (!clientId) { console.error("GOOGLE_CLIENT_ID required"); process.exit(1); }

const keyPair = new Secp256k1Keypair();
const randomness = generateRandomness();
const nonce = generateNonce(keyPair.getPublicKey(), 999999999, randomness);
const authUrl = `https://accounts.google.com/o/oauth2/v2/auth?client_id=${encodeURIComponent(clientId)}` +
  `&response_type=id_token&redirect_uri=${encodeURIComponent(`http://localhost:${PORT}/cb`)}&scope=openid` +
  `&nonce=${encodeURIComponent(nonce)}&prompt=select_account`;

console.log("If the browser does not open, visit:\n" + authUrl + "\n");

const server = createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (url.pathname === "/cb") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html><meta charset="utf-8"><h3>Capturing…</h3><script>
const t = new URLSearchParams(window.location.hash.slice(1)).get("id_token");
if (t) fetch("/capture?id_token=" + encodeURIComponent(t)).then(() => { document.body.innerHTML = "<h3>JWT captured.</h3>"; });
else document.body.innerHTML = "<p>No id_token. Copy the full URL: <pre>" + window.location.href + "</pre></p>";
</script>`);
  } else if (url.pathname === "/capture") {
    const jwt = url.searchParams.get("id_token");
    if (jwt) {
      writeFileSync("/tmp/zkidenaa_jwt.txt", jwt);
      writeFileSync("/tmp/zkidenaa_jwt_params.json", JSON.stringify({
        jwt, skHex: keyPair.getSecretKey(),
        expTimestamp: 999999999,
        randomness: randomness.toString(),
        pubkey: Buffer.from(keyPair.getPublicKey().toSuiBytes()).toString("hex"),
      }));
      console.log("JWT + params saved to /tmp/zkidenaa_jwt_params.json");
      server.close(() => process.exit(0));
    }
    res.writeHead(200).end();
  } else res.writeHead(404).end();
});
server.listen(PORT, () => { console.log("> Listening on http://localhost:8787/cb — opening browser…"); exec(`open "${authUrl}"`); });
#!/usr/bin/env node
/**
 * Multi-token Google OAuth + prover latency campaign.
 *
 * Requires a public HTTPS callback URL (tunnel) registered as an Authorized
 * redirect URI in the Google OAuth client. The user opens /start once; the
 * server chains N OAuth requests (prompt=none after the first) and measures
 * each fresh id_token's prover round-trip.
 *
 * Env:
 *   GOOGLE_CLIENT_ID, PUBLIC_URL (e.g. https://xxx.app.lhr.life), PORT (8790)
 *   HOST=0.0.0.0
 *   N (30), USER_SALT, PROVER_URL, GAP_MS controller delay
 */
import { createServer } from "node:http";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { generateNonce, generateRandomness } from "@mysten/sui/zklogin";

const PORT = Number(process.env.PORT ?? 8790);
const HOST = process.env.HOST ?? "0.0.0.0";
const N = Number(process.env.N ?? 30);
const PUBLIC_URL = process.env.PUBLIC_URL;
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const PROVER = process.env.PROVER_URL ?? "https://prover-dev.mystenlabs.com/v1";
const USER_SALT = process.env.USER_SALT;
if (!PUBLIC_URL || !CLIENT_ID || !USER_SALT) {
  console.error("PUBLIC_URL, GOOGLE_CLIENT_ID and USER_SALT are required");
  process.exit(1);
}
const REDIRECT = new URL("/cb", PUBLIC_URL).toString();
const RUN_SECRET = randomBytes(12).toString("hex");
const STATE_PREFIX = RUN_SECRET + ":";

const sessions = Array.from({ length: N }, (_, i) => {
  const keyPair = new Secp256k1Keypair();
  const randomness = generateRandomness();
  const expTimestamp = Math.floor(Date.now() / 1000) + 3600;
  const nonce = generateNonce(keyPair.getPublicKey(), expTimestamp, randomness);
  const pubkey = BigInt("0x" + Buffer.from(keyPair.getPublicKey().toSuiBytes()).toString("hex"));
  return { index: i, keyPair, randomness, expTimestamp, nonce, pubkey, token: null, prompts: i === 0 ? "select_account" : "none" };
});

function authUrl(i) {
  const s = sessions[i];
  return "https://accounts.google.com/o/oauth2/v2/auth?" +
    `client_id=${encodeURIComponent(CLIENT_ID)}` +
    `&response_type=id_token&redirect_uri=${encodeURIComponent(REDIRECT)}` +
    `&scope=openid&nonce=${encodeURIComponent(s.nonce)}` +
    `&state=${encodeURIComponent(STATE_PREFIX + i)}` +
    `&prompt=${encodeURIComponent(s.prompts)}`;
}

const results = [];
let done = false;
let lastError = null;
const startedAt = new Date().toISOString();

function writeProgress() {
  writeFileSync("/tmp/opencode/multitoken_progress.json", JSON.stringify({
    startedAt,
    n: N,
    captured: results.length,
    results: results.map((r) => ({ ...r, proof_fingerprint: r.proof_fingerprint })),
    lastError,
  }, null, 2));
}

async function measureToken(session, jwt) {
  const t0 = process.hrtime.bigint();
  const res = await fetch(PROVER, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jwt,
      extendedEphemeralPublicKey: session.pubkey.toString(),
      maxEpoch: session.expTimestamp,
      jwtRandomness: session.randomness.toString(),
      salt: USER_SALT,
      keyClaimName: "sub",
    }),
  });
  const text = await res.text();
  const dt = Number(process.hrtime.bigint() - t0) / 1e9;
  if (!res.ok) throw new Error(`prover ${res.status}: ${text.slice(0, 160)}`);
  const body = JSON.parse(text);
  return {
    index: session.index + 1,
    jwt_sha256: createHash("sha256").update(jwt).digest("hex"),
    latency_s: Number(dt.toFixed(3)),
    ok: true,
    proof_fingerprint: body?.proofPoints?.a?.[0]?.toString() ?? null,
  };
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", ...headers });
  res.end(body);
}

const server = createServer(async (req, res) => {
  try {
    const u = new URL(req.url, PUBLIC_URL);
    if (req.method === "GET" && u.pathname === "/") {
      const html = `<!doctype html><meta charset="utf-8"><h2>ZkIdenAA campaign</h2>` +
        `<p>${results.length}/${N} tokens captured.</p>` +
        `<form action="/start"><button>Start / continue</button></form>`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(html);
    }
    if (req.method === "GET" && u.pathname === "/start") {
      if (done) return send(res, 200, "Campaign already complete.");
      res.writeHead(302, { Location: authUrl(Math.min(results.length, N - 1)) });
      return res.end();
    }
    if (req.method === "GET" && u.pathname === "/cb") {
      const html = `<!doctype html><meta charset="utf-8"><h3>Processing...</h3><pre id="s">working</pre><script>
(async () => {
  const out = document.getElementById("s");
  const h = new URLSearchParams(location.hash.slice(1));
  const body = { state: h.get("state"), id_token: h.get("id_token"), error: h.get("error") };
  try {
    const r = await fetch("/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json();
    if (j.next) { out.textContent = j.message || "redirecting..."; location.replace(j.next); }
    else { out.textContent = j.message || "done"; }
  } catch (e) { out.textContent = "error: " + e; }
})();
</script>`;
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(html);
    }
    if (req.method === "POST" && u.pathname === "/token") {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw || "{}");
      const state = String(body.state ?? "");
      if (!state.startsWith(STATE_PREFIX)) return send(res, 400, "bad state");
      const idx = Number(state.slice(STATE_PREFIX.length));
      if (!Number.isInteger(idx) || idx < 0 || idx >= N) return send(res, 400, "bad index");
      const session = sessions[idx];
      if (body.error) {
        lastError = { index: idx, error: body.error };
        writeProgress();
        session.prompts = "select_account";
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ next: authUrl(idx), message: `Google returned ${body.error}; retrying with account selection.` }));
      }
      if (!body.id_token) return send(res, 400, "missing id_token");
      // Avoid duplicate capture of the same state.
      if (!session.token) {
        session.token = body.id_token;
        const rec = await measureToken(session, body.id_token);
        results.push(rec);
        writeProgress();
        console.log(`token ${rec.index}/${N}: ${rec.latency_s} s sha=${rec.jwt_sha256.slice(0, 12)}...`);
      }
      if (results.length >= N) {
        done = true;
        const lat = results.map((r) => r.latency_s).sort((a, b) => a - b);
        const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
        const q = (p) => lat[Math.min(lat.length - 1, Math.ceil(p * lat.length) - 1)];
        const unique = new Set(results.map((r) => r.proof_fingerprint)).size;
        const summary = {
          date: new Date().toISOString(),
          prover: PROVER,
          n_requested: N,
          n_ok: results.length,
          unique_proof_fingerprints: unique,
          distinct_jwt_sha256: new Set(results.map((r) => r.jwt_sha256)).size,
          latency_mean_s: Number(mean(lat).toFixed(3)),
          latency_median_s: Number(lat[Math.floor(lat.length / 2)].toFixed(3)),
          latency_p95_s: Number(q(0.95).toFixed(3)),
          latency_min_s: lat[0],
          latency_max_s: lat[lat.length - 1],
          results,
        };
        mkdirSync(new URL("../reproducibility/test_vectors", import.meta.url), { recursive: true });
        const out = new URL(
          `../reproducibility/test_vectors/prover_multitoken_${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
          import.meta.url,
        );
        writeFileSync(out, JSON.stringify(summary, null, 2));
        console.log("SAVED", out.pathname, JSON.stringify({
          n_ok: summary.n_ok,
          distinct_tokens: summary.distinct_jwt_sha256,
          unique_proofs: summary.unique_proof_fingerprints,
          mean: summary.latency_mean_s,
          p95: summary.latency_p95_s,
        }));
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ message: `Done: ${results.length}/${N}. Results saved.` }));
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ next: authUrl(results.length), message: `Captured ${results.length}/${N}.` }));
    }
    send(res, 404, "not found");
  } catch (e) {
    lastError = { message: String(e?.message ?? e) };
    console.error("server error:", e);
    try { writeProgress(); } catch {}
    send(res, 500, "error: " + (e?.message ?? e));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`listening on http://${HOST}:${PORT}`);
  console.log(`PUBLIC_URL=${PUBLIC_URL}`);
  console.log(`REDIRECT=${REDIRECT}`);
  console.log(`START=${new URL("/start", PUBLIC_URL).toString()}`);
  writeProgress();
});

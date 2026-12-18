#!/usr/bin/env node
/**
 * Concurrent load test with two independent AccountIDs on the staked Base
 * Sepolia registry. Each account has its own proof and ephemeral key.
 *
 * Usage: GAS_PAYER_PK=0x... node scripts/load_concurrent_independent.mjs
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import {
  createPublicClient, createWalletClient, encodeAbiParameters, encodeFunctionData, http, toHex, formatEther,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { recoverAddress } from "viem";
import { baseSepolia } from "viem/chains";
import { decodeSuiPrivateKey } from "@mysten/sui/cryptography";

const pk = process.env.GAS_PAYER_PK;
if (!pk) { console.error("GAS_PAYER_PK required"); process.exit(1); }
const RPC = process.env.RPC_URL ?? "https://sepolia.base.org";
const ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const REGISTRY = process.env.REGISTRY ?? "0x48f388dda418b3352b5a1344be4b767ccb0e55a3";
const WAVES = Number(process.env.WAVES ?? 10);
const publicClient = createPublicClient({ chain: baseSepolia, transport: http(RPC) });
const payer = privateKeyToAccount(pk);
const walletClient = createWalletClient({ chain: baseSepolia, transport: http(RPC), account: payer });

const signerFiles = (process.env.SIGNER_FILES ?? "/tmp/e2e_signer_account_a.json,/tmp/e2e_signer_account_b.json").split(",").map((x) => x.trim()).filter(Boolean);
const signerData = signerFiles.map((p) => JSON.parse(readFileSync(p, "utf8")));
const ephemerals = signerData.map((d) => {
  const { secretKey } = decodeSuiPrivateKey(d.secret_key);
  const acct = privateKeyToAccount(toHex(secretKey));
  if (d.eph_address && acct.address.toLowerCase() !== d.eph_address.toLowerCase()) throw new Error("ephemeral mismatch");
  return acct;
});
if (new Set(signerData.map((d) => d.account_id)).size !== signerData.length) throw new Error("accounts are not independent");

const signerArtifact = JSON.parse(readFileSync(new URL("../verifier/out/KernelZkLoginSigner.sol/KernelZkLoginSigner.json", import.meta.url), "utf8"));
const accountArtifact = JSON.parse(readFileSync(new URL("../verifier/out/ZkLoginAccount.sol/ZkLoginAccount.json", import.meta.url), "utf8"));
const ACCOUNT_HARNESS_ABI = [
  { type: "function", name: "install", stateMutability: "nonpayable", inputs: [{ name: "proof", type: "bytes" }], outputs: [] },
  { type: "function", name: "ping", stateMutability: "nonpayable", inputs: [], outputs: [] },
];
const OP_COMPONENTS = [
  { name: "sender", type: "address" }, { name: "nonce", type: "uint256" },
  { name: "initCode", type: "bytes" }, { name: "callData", type: "bytes" },
  { name: "accountGasLimits", type: "bytes32" }, { name: "preVerificationGas", type: "uint256" },
  { name: "gasFees", type: "bytes32" }, { name: "paymasterAndData", type: "bytes" },
  { name: "signature", type: "bytes" },
];
const ENTRYPOINT_ABI = [
  { type: "function", name: "getNonce", stateMutability: "view", inputs: [{ name: "sender", type: "address" }, { name: "key", type: "uint192" }], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "getUserOpHash", stateMutability: "view", inputs: [{ name: "userOp", type: "tuple", components: OP_COMPONENTS }], outputs: [{ name: "", type: "bytes32" }] },
  { type: "function", name: "handleOps", stateMutability: "nonpayable", inputs: [{ name: "ops", type: "tuple[]", components: OP_COMPONENTS }, { name: "beneficiary", type: "address" }], outputs: [] },
];
const verificationGasLimit = 300_000n;
const callGasLimit = 100_000n;
const preVerificationGas = 100_000n;
const maxFeePerGas = (await publicClient.getGasPrice()) * 2n;
const accountGasLimits = toHex((verificationGasLimit << 128n) | callGasLimit, { size: 32 });
const gasFeesPacked = toHex(maxFeePerGas, { size: 32 });
const callData = encodeFunctionData({ abi: ACCOUNT_HARNESS_ABI, functionName: "ping" });

function buildOp(sender, nonce, signature) {
  return { sender, nonce, initCode: "0x", callData, accountGasLimits, preVerificationGas, gasFees: gasFeesPacked, paymasterAndData: "0x", signature };
}
async function signOp(ephemeral, op) {
  const hash = await publicClient.readContract({ address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getUserOpHash", args: [op] });
  const rawSig = await ephemeral.sign({ hash });
  const recovered = await recoverAddress({ hash, signature: rawSig });
  if (recovered.toLowerCase() !== ephemeral.address.toLowerCase()) throw new Error("signature recovery mismatch");
  const encoded = encodeAbiParameters(
    [{ type: "tuple", components: [{ name: "ephemeralSignature", type: "bytes" }, { name: "proof", type: "tuple", components: [{ name: "optionalEncodedProof", type: "bytes" }] }] }],
    [{ ephemeralSignature: rawSig, proof: { optionalEncodedProof: "0x" } }],
  );
  return buildOp(op.sender, op.nonce, "0x" + encoded.slice(66));
}

console.log("payer", payer.address, "balance", formatEther(await publicClient.getBalance({ address: payer.address })));
const deploySignerHash = await walletClient.deployContract({ abi: signerArtifact.abi, bytecode: signerArtifact.bytecode.object, args: [REGISTRY] });
const deploySignerReceipt = await publicClient.waitForTransactionReceipt({ hash: deploySignerHash });
const signer = deploySignerReceipt.contractAddress;
console.log("signer", signer, "gas", deploySignerReceipt.gasUsed);

const accounts = [];
for (let i = 0; i < signerData.length; i++) {
  const deployAccountHash = await walletClient.deployContract({ abi: accountArtifact.abi, bytecode: accountArtifact.bytecode.object, args: [signer] });
  const deployAccountReceipt = await publicClient.waitForTransactionReceipt({ hash: deployAccountHash });
  const account = deployAccountReceipt.contractAddress;
  const pd = signerData[i].proof_data;
  const proofData = pd.startsWith("0x") ? pd : "0x" + pd;
  await publicClient.simulateContract({ account: payer, address: account, abi: ACCOUNT_HARNESS_ABI, functionName: "install", args: [proofData] });
  const installHash = await walletClient.writeContract({ address: account, abi: ACCOUNT_HARNESS_ABI, functionName: "install", args: [proofData] });
  const installReceipt = await publicClient.waitForTransactionReceipt({ hash: installHash });
  if (installReceipt.status !== "success") throw new Error("install failed");
  const fundHash = await walletClient.sendTransaction({ to: account, value: 15_000_000_000_000n });
  await publicClient.waitForTransactionReceipt({ hash: fundHash });
  accounts.push({ index: i + 1, account_id: signerData[i].account_id, address: account, deploy_tx: deployAccountHash, deploy_gas: deployAccountReceipt.gasUsed.toString(), install_tx: installHash, install_gas: installReceipt.gasUsed.toString() });
  console.log(`account ${i + 1}: ${account} id=${signerData[i].account_id.slice(0, 12)}... deploy=${deployAccountReceipt.gasUsed} install=${installReceipt.gasUsed}`);
}

const results = [];
for (let w = 0; w < WAVES; w++) {
  const prepared = [];
  for (let i = 0; i < accounts.length; i++) {
    const acct = accounts[i];
    const nonce = await publicClient.readContract({ address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getNonce", args: [acct.address, 0n] });
    const finalOp = await signOp(ephemerals[i], buildOp(acct.address, nonce, "0x"));
    prepared.push({ acct, op: finalOp });
  }
  const payerNonce = await publicClient.getTransactionCount({ address: payer.address, blockTag: "pending" });
  const waveResults = await Promise.all(prepared.map((p, j) => {
    const data = encodeFunctionData({ abi: ENTRYPOINT_ABI, functionName: "handleOps", args: [[p.op], payer.address] });
    const t0 = process.hrtime.bigint();
    return walletClient.sendTransaction({ to: ENTRYPOINT, data, nonce: payerNonce + j, gas: 600_000n, maxFeePerGas, maxPriorityFeePerGas: 0n })
      .then(async (hash) => {
        const receipt = await publicClient.waitForTransactionReceipt({ hash });
        const dt = Number(process.hrtime.bigint() - t0) / 1e9;
        return { sender: p.acct.address, account_id: p.acct.account_id, tx_hash: hash, status: receipt.status, gas_used: receipt.gasUsed.toString(), block: receipt.blockNumber.toString(), latency_s: Number(dt.toFixed(3)) };
      });
  }));
  for (const r of waveResults) {
    if (r.status !== "success") throw new Error("operation failed: " + r.tx_hash);
    console.log(`wave ${w + 1}: sender=${r.sender.slice(0, 10)} id=${r.account_id.slice(0, 10)} gas=${r.gas_used} latency=${r.latency_s}s`);
  }
  results.push(...waveResults);
}
const lat = results.map((r) => r.latency_s).sort((a, b) => a - b);
const gas = results.map((r) => Number(r.gas_used));
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
const p95 = lat[Math.min(lat.length - 1, Math.ceil(0.95 * lat.length) - 1)];
const summary = {
  date: new Date().toISOString(), chain: "base_sepolia", registry: REGISTRY, signer,
  signer_deploy_tx: deploySignerHash, signer_deploy_gas: deploySignerReceipt.gasUsed.toString(),
  accounts, waves: WAVES, concurrent_accounts: accounts.length, independent_account_ids: true,
  n: results.length, latency_mean_s: Number(mean(lat).toFixed(3)), latency_p95_s: Number(p95.toFixed(3)),
  latency_min_s: Number(lat[0].toFixed(3)), latency_max_s: Number(lat[lat.length - 1].toFixed(3)),
  gas_mean: Math.round(mean(gas)), gas_min: Math.min(...gas), gas_max: Math.max(...gas), results,
};
mkdirSync(new URL("../reproducibility/test_vectors", import.meta.url), { recursive: true });
const out = new URL(`../reproducibility/test_vectors/${process.env.OUT_PREFIX ?? "load_concurrent_fanout"}_${new Date().toISOString().replace(/[:.]/g, "-")}.json`, import.meta.url);
writeFileSync(out, JSON.stringify(summary, null, 2));
console.log("SUMMARY", JSON.stringify({ n: summary.n, mean: summary.latency_mean_s, p95: summary.latency_p95_s, gas_mean: summary.gas_mean }));
console.log("saved", out.pathname);

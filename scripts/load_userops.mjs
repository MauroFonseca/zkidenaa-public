#!/usr/bin/env node
/**
 * Load test for sequential ERC-4337 UserOperations on Arbitrum Sepolia.
 *
 * Deploys the minimal ZkLoginAccount harness, installs the deterministic
 * KernelZkLoginSigner with the proof in /tmp/e2e_signer.json, then sends N
 * sequential handleOps transactions signed by the current ephemeral key.
 *
 * Usage:
 *   GAS_PAYER_PK=0x... LOAD_N=20 node scripts/load_userops.mjs
 *
 * Reads /tmp/e2e_signer.json (written by e2e_update_account.mjs).
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  encodeFunctionData,
  http,
  toHex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { recoverAddress } from "viem";
import { arbitrumSepolia } from "viem/chains";
import { decodeSuiPrivateKey } from "@mysten/sui/cryptography";

const RPC_URL = process.env.RPC_URL ?? "https://sepolia-rollup.arbitrum.io/rpc";
const ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const SIGNER = "0x49763161c0951bfb13cb49a127fe8c2efc59d880";
const PK = process.env.GAS_PAYER_PK;
if (!PK) {
  console.error("GAS_PAYER_PK is required");
  process.exit(1);
}
const N = Number(process.env.LOAD_N ?? 20);
const EXISTING_ACCOUNT = process.env.LOAD_ACCOUNT;
const PAYER = privateKeyToAccount(PK);
const publicClient = createPublicClient({ chain: arbitrumSepolia, transport: http(RPC_URL) });
const walletClient = createWalletClient({ chain: arbitrumSepolia, transport: http(RPC_URL), account: PAYER });

const signerData = JSON.parse(readFileSync("/tmp/e2e_signer.json", "utf8"));
const { secretKey } = decodeSuiPrivateKey(signerData.secret_key);
const ephemeral = privateKeyToAccount(toHex(secretKey));
if (ephemeral.address.toLowerCase() !== signerData.eph_address.toLowerCase()) {
  throw new Error("ephemeral key does not match the registry ephAddress in /tmp/e2e_signer.json");
}

const accountArtifact = JSON.parse(
  readFileSync(new URL("../verifier/out/ZkLoginAccount.sol/ZkLoginAccount.json", import.meta.url), "utf8")
);
const ACCOUNT_ABI = accountArtifact.abi;
const ACCOUNT_BYTECODE = accountArtifact.bytecode.object;

const ACCOUNT_HARNESS_ABI = [
  { type: "function", name: "install", stateMutability: "nonpayable", inputs: [{ name: "proof", type: "bytes" }], outputs: [] },
  { type: "function", name: "ping", stateMutability: "nonpayable", inputs: [], outputs: [] },
];

const OP_COMPONENTS = [
  { name: "sender", type: "address" },
  { name: "nonce", type: "uint256" },
  { name: "initCode", type: "bytes" },
  { name: "callData", type: "bytes" },
  { name: "accountGasLimits", type: "bytes32" },
  { name: "preVerificationGas", type: "uint256" },
  { name: "gasFees", type: "bytes32" },
  { name: "paymasterAndData", type: "bytes" },
  { name: "signature", type: "bytes" },
];
const ENTRYPOINT_ABI = [
  {
    type: "function", name: "getNonce", stateMutability: "view",
    inputs: [{ name: "sender", type: "address" }, { name: "key", type: "uint192" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function", name: "getUserOpHash", stateMutability: "view",
    inputs: [{ name: "userOp", type: "tuple", components: OP_COMPONENTS }],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function", name: "handleOps", stateMutability: "nonpayable",
    inputs: [
      { name: "ops", type: "tuple[]", components: OP_COMPONENTS },
      { name: "beneficiary", type: "address" },
    ],
    outputs: [],
  },
];

const verificationGasLimit = 300_000n;
const callGasLimit = 100_000n;
const preVerificationGas = 100_000n;
const maxPriorityFeePerGas = 0n;
const gasPrice = await publicClient.getGasPrice();
const maxFeePerGas = gasPrice * 2n;
const accountGasLimits = toHex((verificationGasLimit << 128n) | callGasLimit, { size: 32 });
const gasFees = toHex((maxPriorityFeePerGas << 128n) | maxFeePerGas, { size: 32 });
const callData = encodeFunctionData({ abi: ACCOUNT_HARNESS_ABI, functionName: "ping" });

function buildUserOp(sender, nonce, signature) {
  return {
    sender,
    nonce,
    initCode: "0x",
    callData,
    accountGasLimits,
    preVerificationGas,
    gasFees,
    paymasterAndData: "0x",
    signature,
  };
}

async function encodeSignature(userOpHash) {
  const rawSig = await ephemeral.sign({ hash: userOpHash });
  const recovered = await recoverAddress({ hash: userOpHash, signature: rawSig });
  if (recovered.toLowerCase() !== ephemeral.address.toLowerCase()) {
    throw new Error("signature recovery mismatch");
  }
  const encoded = encodeAbiParameters(
    [{
      type: "tuple",
      components: [
        { name: "ephemeralSignature", type: "bytes" },
        { name: "proof", type: "tuple", components: [{ name: "optionalEncodedProof", type: "bytes" }] },
      ],
    }],
    [{ ephemeralSignature: rawSig, proof: { optionalEncodedProof: "0x" } }],
  );
  return "0x" + encoded.slice(66);
}

console.log(`payer: ${PAYER.address}`);
console.log(`ephemeral: ${ephemeral.address}`);
let accountAddress;
let deployHash = null;
let deployReceipt = null;
let installHash = null;
let installReceipt = null;
if (EXISTING_ACCOUNT) {
  accountAddress = EXISTING_ACCOUNT;
  console.log("reusing account:", accountAddress);
} else {
  console.log("deploying ZkLoginAccount harness...");
  deployHash = await walletClient.deployContract({
    abi: ACCOUNT_ABI,
    bytecode: ACCOUNT_BYTECODE,
    args: [SIGNER],
  });
  deployReceipt = await publicClient.waitForTransactionReceipt({ hash: deployHash });
  accountAddress = deployReceipt.contractAddress;
  console.log("account:", accountAddress, "deploy gas:", deployReceipt.gasUsed?.toString());

  const proofData = signerData.proof_data.startsWith("0x") ? signerData.proof_data : "0x" + signerData.proof_data;
  // Simulate install before sending to catch encoding errors.
  await publicClient.simulateContract({
    account: PAYER,
    address: accountAddress,
    abi: ACCOUNT_HARNESS_ABI,
    functionName: "install",
    args: [proofData],
  });
  console.log("install simulated OK, sending...");
  installHash = await walletClient.writeContract({
    address: accountAddress,
    abi: ACCOUNT_HARNESS_ABI,
    functionName: "install",
    args: [proofData],
  });
  installReceipt = await publicClient.waitForTransactionReceipt({ hash: installHash });
  console.log("install tx:", installHash, "status:", installReceipt.status, "gas:", installReceipt.gasUsed?.toString());
  if (installReceipt.status !== "success") throw new Error("install failed");
}

const results = [];
for (let i = 0; i < N; i++) {
  const nonce = await publicClient.readContract({
    address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getNonce", args: [accountAddress, 0n],
  });
  const baseOp = buildUserOp(accountAddress, nonce, "0x");
  const userOpHash = await publicClient.readContract({
    address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "getUserOpHash", args: [baseOp],
  });
  const signature = await encodeSignature(userOpHash);
  const finalOp = buildUserOp(accountAddress, nonce, signature);
  const t0 = process.hrtime.bigint();
  const hash = await walletClient.writeContract({
    address: ENTRYPOINT, abi: ENTRYPOINT_ABI, functionName: "handleOps", args: [[finalOp], PAYER.address],
  });
  const receipt = await publicClient.waitForTransactionReceipt({ hash });
  const dt = Number(process.hrtime.bigint() - t0) / 1e9;
  if (receipt.status !== "success") throw new Error(`op ${i + 1} failed: ${hash}`);
  results.push({
    index: i + 1,
    nonce: nonce.toString(),
    tx_hash: hash,
    block: receipt.blockNumber?.toString(),
    gas_used: receipt.gasUsed?.toString(),
    latency_s: Number(dt.toFixed(3)),
  });
  console.log(`op ${i + 1}/${N}: gas=${receipt.gasUsed} latency=${dt.toFixed(3)}s tx=${hash}`);
}

const lat = results.map((r) => r.latency_s).sort((a, b) => a - b);
const gas = results.map((r) => Number(r.gas_used));
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
const p95 = lat[Math.min(lat.length - 1, Math.ceil(0.95 * lat.length) - 1)];
const summary = {
  date: new Date().toISOString(),
  chain: "arbitrum_sepolia",
  account: accountAddress,
  signer: SIGNER,
  registry: "0x0aae0f53De7A398fa3481036faBc096B2373b3a1",
  deploy_tx: deployHash,
  deploy_gas: deployReceipt?.gasUsed?.toString() ?? null,
  install_tx: installHash,
  install_gas: installReceipt?.gasUsed?.toString() ?? null,
  n: N,
  latency_mean_s: Number(mean(lat).toFixed(3)),
  latency_p95_s: Number(p95.toFixed(3)),
  latency_min_s: Number(lat[0].toFixed(3)),
  latency_max_s: Number(lat[lat.length - 1].toFixed(3)),
  gas_mean: Math.round(mean(gas)),
  results,
};
mkdirSync(new URL("../reproducibility/test_vectors", import.meta.url), { recursive: true });
const out = new URL(
  `../reproducibility/test_vectors/load_${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
  import.meta.url,
);
writeFileSync(out, JSON.stringify(summary, null, 2));
console.log("summary:", JSON.stringify({ n: N, latency_mean_s: summary.latency_mean_s, latency_p95_s: summary.latency_p95_s, gas_mean: summary.gas_mean }));
console.log("saved:", out.pathname);

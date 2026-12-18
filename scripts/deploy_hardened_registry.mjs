#!/usr/bin/env node
/**
 * Deploys the hardened ZkLoginRegistry on Base Sepolia with the existing
 * verifiers and JWK oracle, without staking it. Used to measure the hardened
 * updateAccount path on a testnet.
 *
 * Usage: GAS_PAYER_PK=0x... node scripts/deploy_hardened_registry.mjs
 */
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, formatEther } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

const pk = process.env.GAS_PAYER_PK;
if (!pk) { console.error("GAS_PAYER_PK required"); process.exit(1); }
const RPC = process.env.RPC_URL ?? "https://sepolia.base.org";
const publicClient = createPublicClient({ chain: baseSepolia, transport: http(RPC) });
const walletClient = createWalletClient({ chain: baseSepolia, transport: http(RPC), account: privateKeyToAccount(pk) });
const artifact = JSON.parse(readFileSync(new URL("../verifier/out/ZkLoginRegistry.sol/ZkLoginRegistry.json", import.meta.url), "utf8"));
let bytecode = artifact.bytecode.object;
// Link the deployed PoseidonT3 library on Base Sepolia.
bytecode = bytecode.replace(/__\$[0-9a-f]{34}\$__/g, "2460390f2c069458620bd2f52129c274c1b5f412");
if (bytecode.includes("__$")) throw new Error("unlinked placeholder remains");
const ORACLE = process.env.ORACLE ?? "0xE9f5b59817b26E372a5BecE21a7651b8b48ea760";
const JWT = process.env.JWT_VERIFIER ?? "0x8f468e988d462d6e870c3d0502af0eab5fcd1197";
const COMPAT = process.env.COMPAT_VERIFIER ?? "0xdfac677c2e4973b76e7121dbd8413e732b75fb85";
console.log("payer", walletClient.account.address, "balance", formatEther(await publicClient.getBalance({ address: walletClient.account.address })));
const hash = await walletClient.deployContract({ abi: artifact.abi, bytecode: "0x" + bytecode.replace(/^0x/, ""), args: [ORACLE, JWT, COMPAT] });
const receipt = await publicClient.waitForTransactionReceipt({ hash });
console.log(JSON.stringify({
  registry: receipt.contractAddress,
  deploy_tx: hash,
  deploy_gas: receipt.gasUsed.toString(),
  deploy_block: receipt.blockNumber.toString(),
  status: receipt.status,
}));

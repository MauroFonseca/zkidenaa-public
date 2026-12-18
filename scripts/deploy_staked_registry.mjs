#!/usr/bin/env node
/**
 * Deploys the current ZkLoginRegistry implementation on Base Sepolia and
 * stakes it on the canonical EntryPoint. Used for the staked-registry
 * measurement.
 *
 * Usage: GAS_PAYER_PK=0x... node scripts/deploy_staked_registry.mjs
 */
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, parseEther, formatEther } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

const pk = process.env.GAS_PAYER_PK;
if (!pk) {
  console.error("GAS_PAYER_PK is required");
  process.exit(1);
}
const RPC = process.env.RPC_URL ?? "https://sepolia.base.org";
const publicClient = createPublicClient({ chain: baseSepolia, transport: http(RPC) });
const walletClient = createWalletClient({ chain: baseSepolia, transport: http(RPC), account: privateKeyToAccount(pk) });
const artifact = JSON.parse(readFileSync(new URL("../verifier/out/ZkLoginRegistry.sol/ZkLoginRegistry.json", import.meta.url), "utf8"));
const ORACLE = process.env.ORACLE ?? "0xE9f5b59817b26E372a5BecE21a7651b8b48ea760";
const JWT = process.env.JWT_VERIFIER ?? "0x8f468e988d462d6e870c3d0502af0eab5fcd1197";
const COMPAT = process.env.COMPAT_VERIFIER ?? "0xdfac677c2e4973b76e7121dbd8413e732b75fb85";
const ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";
const STAKE_WEI = parseEther(process.env.STAKE_ETH ?? "0.001");

console.log("payer", walletClient.account.address, "balance", formatEther(await publicClient.getBalance({ address: walletClient.account.address })));
const hash = await walletClient.deployContract({
  abi: artifact.abi,
  bytecode: artifact.bytecode.object,
  args: [ORACLE, JWT, COMPAT],
});
const receipt = await publicClient.waitForTransactionReceipt({ hash });
const registry = receipt.contractAddress;
console.log("deploy tx", hash, "status", receipt.status, "gas", receipt.gasUsed, "registry", registry);
const owner = await publicClient.readContract({ address: registry, abi: artifact.abi, functionName: "owner" });
console.log("registry owner", owner);

const stakeAbi = [{
  type: "function", name: "addStake", stateMutability: "payable",
  inputs: [{ name: "entryPoint", type: "address" }, { name: "unstakeDelaySec", type: "uint32" }], outputs: [],
}];
const stakeHash = await walletClient.writeContract({
  address: registry, abi: stakeAbi, functionName: "addStake",
  args: [ENTRYPOINT, 86400], value: STAKE_WEI,
});
const stakeReceipt = await publicClient.waitForTransactionReceipt({ hash: stakeHash });
console.log("stake tx", stakeHash, "status", stakeReceipt.status, "gas", stakeReceipt.gasUsed);

const epAbi = [{
  type: "function", name: "getDepositInfo", stateMutability: "view",
  inputs: [{ name: "account", type: "address" }],
  outputs: [{ name: "info", type: "tuple", components: [
    { name: "deposit", type: "uint256" }, { name: "staked", type: "bool" },
    { name: "stake", type: "uint112" }, { name: "unstakeDelaySec", type: "uint32" },
    { name: "withdrawTime", type: "uint48" },
  ] }],
}];
const info = await publicClient.readContract({ address: ENTRYPOINT, abi: epAbi, functionName: "getDepositInfo", args: [registry] });
console.log("deposit info", info);
console.log(JSON.stringify({
  registry,
  deploy_tx: hash,
  deploy_gas: receipt.gasUsed.toString(),
  deploy_block: receipt.blockNumber.toString(),
  stake_tx: stakeHash,
  stake_gas: stakeReceipt.gasUsed.toString(),
  stake_block: stakeReceipt.blockNumber.toString(),
  stake_wei: STAKE_WEI.toString(),
  staked: info.staked,
  stake_value: info.stake.toString(),
  unstake_delay: info.unstakeDelaySec,
}));

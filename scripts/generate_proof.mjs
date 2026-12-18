#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const outDir = "crypto/circuits/out/zk_login_compatibility";
const inputFile = path.join(outDir, "input.json");
const wasmPath = path.join(outDir, "zk_login_compatibility_js/zk_login_compatibility.wasm");
const r1csPath = path.join(outDir, "zk_login_compatibility.r1cs");
const pkPath = path.join(outDir, "pk.bin");
const vkPath = path.join(outDir, "vk.json");

// Ensure the output directory exists
await fs.ensureDir(outDir);
console.log(chalk.green(`Ensured output directory exists: ${outDir}`));

// Generate the proof
await spinner(chalk.blue(`Generating proof using input: ${inputFile}`), async () => {
  await $`cargo run --package crypto prove \
    ${inputFile} \
    --wasm-path ${wasmPath} \
    --r1cs-path ${r1csPath} \
    --save-pk-path ${pkPath} \
    --save-vk-path ${vkPath}`;
});
console.log(chalk.green(`Proof generated successfully. PK saved to ${pkPath}, VK saved to ${vkPath}`));

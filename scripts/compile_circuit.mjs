#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const circuitPath = "crypto/circuits/zk_login_compatibility.circom";
const outPath = "crypto/circuits/out/zk_login_compatibility";
const circomIncludePath = "node_modules";

// Create the output directory if it doesn't exist
await fs.ensureDir(outPath);
console.log(chalk.green(`Ensured output directory exists: ${outPath}`));

// Compile the circuit
await spinner(chalk.blue(`Compiling circuit: ${circuitPath}`), async () => {
  await $`circom ${circuitPath} --r1cs --wasm --sym -o ${outPath} -l ${circomIncludePath}`;
});
console.log(chalk.green(`Circuit compiled successfully to ${outPath}`));

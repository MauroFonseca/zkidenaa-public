#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const outDir = "crypto/circuits/out/zk_login_compatibility";
const pot16_0000 = path.join(outDir, "pot16_0000.ptau");
const pot16_0001 = path.join(outDir, "pot16_0001.ptau");
const pot16_final = path.join(outDir, "pot16_final.ptau");
const r1csPath = path.join(outDir, "zk_login_compatibility.r1cs");
const zkey_0000 = path.join(outDir, "zk_login_compatibility_0000.zkey");
const zkey_0001 = path.join(outDir, "zk_login_compatibility_0001.zkey");
const verificationKeyPath = path.join(outDir, "verification_key.json");

// Ensure the output directory exists
await fs.ensureDir(outDir);
console.log(chalk.green(`Ensured output directory exists: ${outDir}`));

// Powers of Tau ceremony
await spinner(chalk.blue(`Starting Powers of Tau ceremony...`), async () => {
  await $`npx snarkjs powersoftau new bn128 16 ${pot16_0000} -v`;
  console.log(chalk.grey(`  Generated initial ptau: ${pot16_0000}`));
  await $`npx snarkjs powersoftau contribute ${pot16_0000} ${pot16_0001} --name="First contribution" -v`;
  console.log(chalk.grey(`  Contributed to ptau: ${pot16_0001}`));
  await $`npx snarkjs powersoftau prepare phase2 ${pot16_0001} ${pot16_final} -v`;
  console.log(chalk.grey(`  Prepared phase 2 ptau: ${pot16_final}`));
});
console.log(chalk.green(`Powers of Tau ceremony completed successfully.`));

// Generate zkey
await spinner(chalk.blue(`Generating zkey...`), async () => {
  // Check if r1cs file exists before setup
  if (!await fs.pathExists(r1csPath)) {
    console.error(chalk.red(`Error: R1CS file not found at ${r1csPath}`));
    console.error(chalk.red(`Please run 'npm run compile-circuit' first.`));
    process.exit(1);
  }
  await $`npx snarkjs groth16 setup ${r1csPath} ${pot16_final} ${zkey_0000}`;
  console.log(chalk.grey(`  Generated initial zkey: ${zkey_0000}`));
  await $`npx snarkjs zkey contribute ${zkey_0000} ${zkey_0001} --name="1st Contributor Name" -v`;
  console.log(chalk.grey(`  Contributed to zkey: ${zkey_0001}`));
  await $`npx snarkjs zkey export verificationkey ${zkey_0001} ${verificationKeyPath}`;
  console.log(chalk.grey(`  Exported verification key: ${verificationKeyPath}`));
});
console.log(chalk.green(`Zkey generated and verification key exported successfully.`));

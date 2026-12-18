#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const outDir = "crypto/circuits/out/zk_login_compatibility";
const verifierSolPath = path.join(outDir, "Verifier.sol");
const zkeyPattern = /^zk_login_compatibility_\d+\.zkey$/; // Regex to match zkey files like zk_login_compatibility_0000.zkey

// Ensure the output directory exists
// Although previous steps likely created it, ensureDir is idempotent and good practice.
await fs.ensureDir(outDir);
console.log(chalk.green(`Ensured output directory exists: ${outDir}`));

// Find the latest zkey file
let latestZkeyPath;
await spinner(chalk.blue(`Finding latest zkey file in ${outDir}`), async () => {
  const files = await fs.readdir(outDir);
  const zkeyFiles = files
    .filter(file => zkeyPattern.test(file))
    .sort(); // Simple lexicographical sort, assumes numbering like _0000, _0001

  if (zkeyFiles.length === 0) {
    console.error(chalk.red(`Error: No zkey files matching pattern found in ${outDir}`));
    console.error(chalk.red(`Expected pattern: ${zkeyPattern}`));
    console.error(chalk.red(`Files found: ${files.join(', ') || 'None'}`));
    process.exit(1); // Exit if no zkey file is found
  }

  const latestZkeyFile = zkeyFiles[zkeyFiles.length - 1];
  latestZkeyPath = path.join(outDir, latestZkeyFile);
});

if (!latestZkeyPath) {
    // This check is redundant due to process.exit(1) above, but kept for clarity
    console.error(chalk.red(`Failed to determine the latest zkey file path.`));
    process.exit(1);
}
console.log(chalk.green(`Using latest zkey file: ${latestZkeyPath}`));


// Generate the verifier using the latest zkey
await spinner(chalk.blue(`Generating verifier contract: ${verifierSolPath}`), async () => {
  await $`npx snarkjs zkey export solidityverifier ${latestZkeyPath} ${verifierSolPath}`;
});
console.log(chalk.green(`Verifier contract generated successfully: ${verifierSolPath}`));

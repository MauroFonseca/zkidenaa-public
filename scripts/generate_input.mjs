#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const outDir = "crypto/circuits/out/zk_login_compatibility";
const inputFile = "crypto/data/sample.json";
const outputFile = path.join(outDir, "input.json");

// Ensure the output directory exists
await fs.ensureDir(outDir);
console.log(chalk.green(`Ensured output directory exists: ${outDir}`));

// Generate the input
await spinner(chalk.blue(`Generating input from ${inputFile}`), async () => {
  const result = await $`cargo run --package crypto input-hash ${inputFile}`;
  await fs.writeFile(outputFile, result.stdout);
});
console.log(chalk.green(`Input generated successfully to ${outputFile}`));

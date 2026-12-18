#!/usr/bin/env zx

import { usePowerShell, useBash } from "zx";
process.platform === "win32" ? usePowerShell() : useBash();

const outDir = "crypto/circuits/out/zk_login";
const zkeyRepoOrg = "sui-foundation";
const zkeyRepoName = "zklogin-ceremony-contributions";
const zkeyFilePath = "zkLogin-test.zkey";
const zkeyRef = "main"; // Or "refs/heads/main"
const zkeyLocalPath = path.join(outDir, zkeyFilePath);
const verifierSolPath = path.join(outDir, "Verifier.sol");

async function downloadLfsFile(org, repo, filePath, ref, destinationPath) {
  console.log(chalk.blue(`Attempting to download LFS file: ${filePath}`));

  // 1. Get file content info (which contains LFS pointer)
  const contentsUrl = `https://api.github.com/repos/${org}/${repo}/contents/${filePath}?ref=${ref}`;
  console.log(chalk.gray(`  Fetching content info from: ${contentsUrl}`));
  let contentResponse;
  try {
    contentResponse = await fetch(contentsUrl, {
      headers: { Accept: "application/vnd.github.v3+json" },
    });
  } catch (error) {
    console.error(chalk.red(`  Error fetching content info: ${error.message}`));
    throw error;
  }

  if (!contentResponse.ok) {
    const errorText = await contentResponse.text();
    console.error(chalk.red(`  Failed to fetch content info: ${contentResponse.status} ${contentResponse.statusText}`));
    console.error(chalk.red(`  Response: ${errorText}`));
    throw new Error(`Failed to fetch content info for ${filePath}`);
  }

  const contentData = await contentResponse.json();

  if (contentData.type !== 'file' || contentData.encoding !== 'base64' || !contentData.content) {
      console.error(chalk.red(`  Unexpected content data format or file type.`));
      console.error(chalk.red(`  Data: ${JSON.stringify(contentData, null, 2)}`));
      throw new Error(`Unexpected content data format for ${filePath}`);
  }

  // 2. Decode LFS pointer and extract oid/size
  const lfsPointer = Buffer.from(contentData.content, 'base64').toString('utf8');
  console.log(chalk.gray(`  LFS Pointer:\n${lfsPointer}`));
  const oidMatch = lfsPointer.match(/oid sha256:([a-f0-9]{64})/);
  const sizeMatch = lfsPointer.match(/size (\d+)/);

  if (!oidMatch || !sizeMatch) {
    console.error(chalk.red(`  Could not parse LFS pointer: ${lfsPointer}`));
    throw new Error(`Failed to parse LFS pointer for ${filePath}`);
  }
  const oid = oidMatch[1];
  const size = parseInt(sizeMatch[1], 10);
  console.log(chalk.gray(`  Extracted OID: ${oid}, Size: ${size}`));

  // 3. Request LFS download URL
  const lfsBatchUrl = `https://github.com/${org}/${repo}.git/info/lfs/objects/batch`;
  const lfsPayload = {
    operation: "download",
    transfer: ["basic"],
    objects: [{ oid: oid, size: size }],
    ref: { name: ref } // Include ref for potential access control
  };
  console.log(chalk.gray(`  Requesting LFS download URL from: ${lfsBatchUrl}`));

  let lfsResponse;
  try {
    lfsResponse = await fetch(lfsBatchUrl, {
      method: "POST",
      headers: {
        "Accept": "application/vnd.git-lfs+json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(lfsPayload),
    });
  } catch (error) {
    console.error(chalk.red(`  Error requesting LFS download URL: ${error.message}`));
    throw error;
  }

  if (!lfsResponse.ok) {
    const errorText = await lfsResponse.text();
    console.error(chalk.red(`  Failed to request LFS download URL: ${lfsResponse.status} ${lfsResponse.statusText}`));
    console.error(chalk.red(`  Response: ${errorText}`));
    throw new Error(`Failed to get LFS download URL for ${filePath}`);
  }

  const lfsData = await lfsResponse.json();

  if (!lfsData.objects || lfsData.objects.length === 0 || !lfsData.objects[0].actions || !lfsData.objects[0].actions.download || !lfsData.objects[0].actions.download.href) {
      if (lfsData.objects?.[0]?.error) {
          console.error(chalk.red(`  LFS API Error: ${lfsData.objects[0].error.code} - ${lfsData.objects[0].error.message}`));
      } else {
          console.error(chalk.red(`  Could not find download URL in LFS response.`));
          console.error(chalk.red(`  Response: ${JSON.stringify(lfsData, null, 2)}`));
      }
      throw new Error(`Could not get download URL from LFS batch response for ${filePath}`);
  }

  const downloadUrl = lfsData.objects[0].actions.download.href;
  console.log(chalk.gray(`  Obtained download URL: ${downloadUrl.substring(0, 80)}...`));

  // 4. Download the actual file
  console.log(chalk.gray(`  Downloading actual file content...`));
  let fileResponse;
  try {
    fileResponse = await fetch(downloadUrl);
  } catch (error) {
    console.error(chalk.red(`  Error downloading LFS file content: ${error.message}`));
    throw error;
  }

  if (!fileResponse.ok) {
    const errorText = await fileResponse.text();
    console.error(chalk.red(`  Failed to download file content: ${fileResponse.status} ${fileResponse.statusText}`));
    console.error(chalk.red(`  Response: ${errorText}`));
    throw new Error(`Failed to download file content from ${downloadUrl}`);
  }

  // Write file to destination
  const buffer = await fileResponse.arrayBuffer();
  await fs.writeFile(destinationPath, Buffer.from(buffer));
  console.log(chalk.green(`  Successfully downloaded and saved LFS file to ${destinationPath}`));
}

// Ensure the output directory exists
await fs.ensureDir(outDir);
console.log(chalk.green(`Ensured output directory exists: ${outDir}`));

// Check if the verification key already exists
if (await fs.exists(zkeyLocalPath)) {
  console.log(chalk.yellow(`Verification key already exists at ${zkeyLocalPath}. Skipping download.`));
} else {
  // Download the verification key using LFS method
  await spinner(chalk.blue(`Downloading LFS verification key: ${zkeyFilePath}`), async () => {
    try {
      await downloadLfsFile(zkeyRepoOrg, zkeyRepoName, zkeyFilePath, zkeyRef, zkeyLocalPath);
    } catch (error) {
      console.error(chalk.red(`\nError downloading LFS file: ${error.message}`));
      // Optionally clean up partially downloaded file if necessary
      if (await fs.exists(zkeyLocalPath)) {
          await fs.remove(zkeyLocalPath);
      }
      process.exit(1); // Exit if download fails
    }
  });
  console.log(chalk.green(`Verification key downloaded successfully to ${zkeyLocalPath}`));
}

// Generate the verifier
await spinner(chalk.blue(`Generating verifier contract: ${verifierSolPath}`), async () => {
  // Check if zkey file exists before trying to use it
  if (!await fs.exists(zkeyLocalPath)) {
      console.error(chalk.red(`\nError: zkey file not found at ${zkeyLocalPath} after download attempt.`));
      process.exit(1);
  }
  try {
    await $`npx snarkjs zkey export solidityverifier ${zkeyLocalPath} ${verifierSolPath}`;
  } catch (error) {
      console.error(chalk.red(`\nError generating verifier contract: ${error.message || error}`));
      // Log stderr if available from zx process error
      if (error.stderr) {
          console.error(chalk.red(`snarkjs stderr:\n${error.stderr}`));
      }
      process.exit(1);
  }
});
console.log(chalk.green(`Verifier contract generated successfully: ${verifierSolPath}`));

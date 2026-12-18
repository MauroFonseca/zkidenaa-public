import { http, createConfig } from "@wagmi/core"
import { mainnet, sepolia } from "@wagmi/core/chains"
import { zeroAddress } from "viem";

import { encodeSignature, generateRandomKeyPair, generateZkLoginProofParams } from "../index.js";

async function main() {
    const rpcConfig = createConfig({
        chains: [mainnet, sepolia],
        transports: {
            [mainnet.id]: http(),
            [sepolia.id]: http(),
        },
    });

    const keyPair = generateRandomKeyPair();

    const generateResult = await generateZkLoginProofParams({
        rpcConfig,
        proverUrl: "http://localhost:3000",
        registryAddress: zeroAddress,
        accountIdentifier: undefined,
        keyPair,
        userSalt: 356056415998310318620293713373311202620039121728375561606222215809226782212n,
        zkLoginCompatibilityCircuitWasmPath: "proving/zk_login_compatibility.wasm",
        zkLoginCompatibilityCircuitZkeyPath: "proving/zk_login_compatibility.zkey",
        handleGetJwt: async (nonce: string) => {
            return "";
        },
    });

    console.log(generateResult);
    console.log(encodeSignature({
        ephemeralSignature: "0x",
        proof: generateResult.proof,
    }));
}

main();

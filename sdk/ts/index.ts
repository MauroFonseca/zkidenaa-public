import * as snarkjs from "snarkjs";

import { readContract, Config as WagmiConfig } from "@wagmi/core";
import { genAddressSeed, generateNonce, generateRandomness, poseidonHash } from "@mysten/sui/zklogin";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";

import { BN254_MODULUS, DEFAULT_EXP_TIMESTAMP_STEP, DEV_PROVER_URL, MAX_HEADER_LEN, MAX_ISS_LEN_B64, PACK_WIDTH, RSA_MODULUS_BIT_LEN, ZK_LOGIN_REGISTRY_ABI, GOOGLE_OAUTH_CERTS } from "./utils/constants";
import { Address, bytesToHex, encodeAbiParameters, Hex, hexToBytes, keccak256, pad, sliceHex, stringToBytes, toBytes, toHex, zeroAddress } from "viem";
import { publicKeyToAddress } from "viem/utils";
import { jwtDecode } from "jwt-decode";

/**
 * Parameters required for generating a ZKLogin signature.
 */
interface GenerateSignatureParams {
    /** Wagmi configuration object for RPC interactions. */
    rpcConfig: Readonly<WagmiConfig>;
    /** The endpoint of the prover service. */
    proverUrl?: string;
    /** Address of the ZkLoginRegistry contract. */
    registryAddress: Hex;
    /** The message payload (typically a hash) to be signed. */
    payload: Hex;
    /** The unique identifier for the ZKLogin account. */
    accountIdentifier: Hex | undefined;
    /** Number of seconds for which the ephemeral key should be valid. Defaults to 3600. */
    expTimestampStep?: number;
    /** Optional pre-generated ephemeral keypair. If not provided, a new one will be generated. */
    keyPair?: Secp256k1Keypair;
    /** Optional user-provided salt. If not provided, handleGenerateUserSalt will be called. */
    userSalt?: bigint;
    /** Path to the WASM file of the zkLogin compatibility circuit. */
    zkLoginCompatibilityCircuitWasmPath: string;
    /** Path to the ZKey file of the zkLogin compatibility circuit. */
    zkLoginCompatibilityCircuitZkeyPath: string;
    /** Async function to retrieve the JWT, given a nonce. */
    handleGetJwt: (nonce: string) => Promise<string>;
    /** Async function to generate the user salt if not provided. */
    handleGenerateUserSalt: () => Promise<bigint>;
    /** Async function to handle signing a message. If not provided, the usual keyPair.sign method will be used. */
    handleSignMessage?: (keyPair: Secp256k1Keypair, message: Uint8Array) => Promise<Uint8Array>;
    /** Async function to generate the 16-bytes randomness. If not provided, a default implementation will be used. */
    handleGenerateRandomnessB64?: () => Promise<string>;
}

/**
 * Parses the generate signature parameters.
 * @param params - The parameters to parse.
 * @returns The parsed parameters.
 */
async function parseGenerateSignatureParams(params: GenerateSignatureParams): Promise<Required<GenerateSignatureParams>> {
    return {
        ...params,
        proverUrl: params.proverUrl ?? DEV_PROVER_URL,
        expTimestampStep: params.expTimestampStep ?? DEFAULT_EXP_TIMESTAMP_STEP,
        keyPair: params.keyPair ?? generateRandomKeyPair(),
        userSalt: params.userSalt ?? await params.handleGenerateUserSalt(),
        handleSignMessage: params.handleSignMessage ?? (async (keyPair: Secp256k1Keypair, message: Uint8Array) => {
            return await keyPair.sign(message);
        }),
        handleGenerateRandomnessB64: params.handleGenerateRandomnessB64 ?? (async () => {
            return generateRandomness();
        }),
    };
}

/**
 * Response containing the generated ZKLogin signature and the keypair used.
 */
interface GenerateSignatureResponse {
    /** The encoded ZKLogin signature (including optional proof). */
    signature: Hex;
    /** The ephemeral signature. */
    ephemeralSignature: Hex;
    /** The proof. */
    proof?: Proof;
    /** The ephemeral keypair used for the signature. */
    keyPair: Secp256k1Keypair;
    /** Account identifier used for the signature. */
    accountIdentifier: Hex;
}

/**
 * Parameters required for generating ZKLogin proof parameters.
 */
interface GenerateZkLoginProofParams {
    /** Wagmi configuration object for RPC interactions. */
    rpcConfig: Readonly<WagmiConfig>;
    /** The endpoint of the prover service. */
    proverUrl?: string;
    /** Address of the ZkLoginRegistry contract. */
    registryAddress: Hex; // Needed to check current account state potentially? Or maybe not needed if we always generate? Let's keep for now.
    /** The unique identifier for the ZKLogin account. */
    accountIdentifier: Hex | undefined;
    /** Number of seconds for which the ephemeral key should be valid. Defaults to 3600. */
    expTimestampStep?: number;
    /** The ephemeral keypair to generate the proof for. */
    keyPair: Secp256k1Keypair;
    /** The user salt associated with the account identifier. */
    userSalt: bigint;
    /** Path to the WASM file of the zkLogin compatibility circuit. */
    zkLoginCompatibilityCircuitWasmPath: string;
    /** Path to the ZKey file of the zkLogin compatibility circuit. */
    zkLoginCompatibilityCircuitZkeyPath: string;
    /** Async function to retrieve the JWT, given a nonce. */
    handleGetJwt: (nonce: string) => Promise<string>;
    /** Async function to generate the 16-bytes randomness. If not provided, a default implementation will be used. */
    handleGenerateRandomnessB64?: () => Promise<string>;
}

/**
 * Parses the generate ZKLogin proof parameters.
 * @param params - The parameters to parse.
 * @returns The parsed parameters.
 */
async function parseGenerateZkLoginProofParams(params: GenerateZkLoginProofParams): Promise<Required<GenerateZkLoginProofParams>> {
    return {
        ...params,
        proverUrl: params.proverUrl ?? DEV_PROVER_URL,
        expTimestampStep: params.expTimestampStep ?? DEFAULT_EXP_TIMESTAMP_STEP,
        keyPair: params.keyPair ?? generateRandomKeyPair(),
        handleGenerateRandomnessB64: params.handleGenerateRandomnessB64 ?? (async () => {
            return generateRandomness();
        }),
    };
}

/**
 * Generates a random Secp256k1 keypair.
 * @returns A new Secp256k1Keypair.
 */
export function generateRandomKeyPair() : Secp256k1Keypair {
    return new Secp256k1Keypair();
}

/**
 * Validates if the user salt is within the acceptable range (0 < userSalt < BN254_MODULUS).
 * @param userSalt - The user salt bigint.
 * @returns True if the salt is valid, false otherwise.
 */
function validateUserSalt(userSalt: bigint) : boolean {
    return userSalt > BigInt(0) && userSalt < BN254_MODULUS;
}

/**
 * Generates the account identifier based on the user salt and issuer.
 * @param userSalt - The user's unique salt.
 * @param issB64 - The base64 encoded issuer string from the JWT.
 * @returns The account identifier (keccak256 hash).
 */
function generateAccountIdentifier(userSalt: bigint, issB64: string) : Hex {
    if (!issB64) {
        throw new Error("Missing issB64 from JWT");
    }

    return keccak256(
        encodeAbiParameters([
            { name: "addressSeed", type: "uint256" },
            { name: "issB64", type: "bytes" },
        ], [
            BigInt(userSalt),
            toHex(stringToBytes(issB64)),
        ])
    );
}

/**
 * Represents the ZKLogin signature structure, potentially including a proof.
 */
interface Signature {
    /** The signature generated by the ephemeral private key. */
    ephemeralSignature: Hex;
    /** Optional ZK proof for account creation or key rotation. */
    proof?: Proof;
}

/**
 * Represents the Poseidon proof structure.
 */
interface PoseidonProof {
    a: [bigint, bigint];
    b: [[bigint, bigint], [bigint, bigint]];
    c: [bigint, bigint];
    /** Public signals: [zkLoginHash, simplePoseidonHash] */
    pubSignals: [bigint, bigint];
}

/**
 * Represents the JWT proof structure (Groth16).
 */
interface JwtProof {
    a: [bigint, bigint];
    b: [[bigint, bigint], [bigint, bigint]];
    c: [bigint, bigint];
    /** Public signal: [zkLoginHash] */
    pubSignals: [bigint];
}

/**
 * Parameters used within the ZK proof generation and verification.
 */
interface ProofParams {
    /** Ephemeral public key split into two field elements [upper, lower]. */
    ephemeralPubkey: [bigint, bigint];
    /** Address seed derived from the JWT. */
    addressSeed: bigint;
    /** Base64 encoded issuer string. */
    issB64: string;
    /** Index of the issuer claim within the JWT payload (mod 4). */
    issIndexInPayloadMod4: number;
    /** Base64 encoded JWT header. */
    headerB64: string;
    /** Unix timestamp when the ephemeral key expires. */
    expTimestamp: bigint;
    /** RSA modulus (n) split into 128-bit chunks. */
    modulus: bigint[];
    /** Hint for locating the 'kid' field within the JWT header. */
    headerKidHint: {
        beforeKid: string;
        kid: string;
        afterKid: string;
    };
}

/**
 * Represents the combined ZK proofs (Poseidon and JWT) and their parameters.
 * This structure matches the `ZkLogin.Proof` struct in the Solidity contract.
 */
interface Proof {
    poseidonProof: PoseidonProof;
    jwtProof: JwtProof;
    params: ProofParams;
}

export function encodeProof(proof: Proof, slice: boolean = true): Hex {
    console.log("encodeProof", proof, slice, sliceHex(encodeAbiParameters([
        { name: "proof", type: "tuple", components: [
            { name: "poseidonProof", type: "tuple", components: [
                { name: "a", type: "uint256[2]" },
                { name: "b", type: "uint256[2][2]" },
                { name: "c", type: "uint256[2]" },
                { name: "pubSignals", type: "uint256[2]" },
            ]},
            { name: "jwtProof", type: "tuple", components: [
                { name: "a", type: "uint256[2]" },
                { name: "b", type: "uint256[2][2]" },
                { name: "c", type: "uint256[2]" },
                { name: "pubSignals", type: "uint256[1]" },
            ]},
            { name: "params", type: "tuple", components: [
                { name: "ephemeralPubkey", type: "uint256[2]" },
                { name: "addressSeed", type: "uint256" },
                { name: "issB64", type: "string" },
                { name: "issIndexInPayloadMod4", type: "uint8" },
                { name: "headerB64", type: "string" },
                { name: "expTimestamp", type: "uint64" },
                { name: "modulus", type: "uint256[]" },
                { name: "headerKidHint", type: "tuple", components: [
                    { name: "beforeKid", type: "string" },
                    { name: "kid", type: "string" },
                    { name: "afterKid", type: "string" },
                ]},
            ]},
        ]},
    ], [proof]), slice ? 32 : 0));

    return sliceHex(encodeAbiParameters([
        { name: "proof", type: "tuple", components: [
            { name: "poseidonProof", type: "tuple", components: [
                { name: "a", type: "uint256[2]" },
                { name: "b", type: "uint256[2][2]" },
                { name: "c", type: "uint256[2]" },
                { name: "pubSignals", type: "uint256[2]" },
            ]},
            { name: "jwtProof", type: "tuple", components: [
                { name: "a", type: "uint256[2]" },
                { name: "b", type: "uint256[2][2]" },
                { name: "c", type: "uint256[2]" },
                { name: "pubSignals", type: "uint256[1]" },
            ]},
            { name: "params", type: "tuple", components: [
                { name: "ephemeralPubkey", type: "uint256[2]" },
                { name: "addressSeed", type: "uint256" },
                { name: "issB64", type: "string" },
                { name: "issIndexInPayloadMod4", type: "uint8" },
                { name: "headerB64", type: "string" },
                { name: "expTimestamp", type: "uint64" },
                { name: "modulus", type: "uint256[]" },
                { name: "headerKidHint", type: "tuple", components: [
                    { name: "beforeKid", type: "string" },
                    { name: "kid", type: "string" },
                    { name: "afterKid", type: "string" },
                ]},
            ]},
        ]},
    ], [proof]), slice ? 32 : 0);
}

/**
 * Encodes the ZKLogin signature (including optional proof) into ABI-encoded bytes.
 * @param signature - The signature object to encode.
 * @returns The ABI-encoded signature as a Hex string.
 */
export function encodeSignature(signature: Signature): Hex {
    let encodedProof: Hex = "0x";
    if (signature.proof) {
        // Encode the inner Proof struct first
        encodedProof = encodeProof(signature.proof, false);
    }

    console.log("encodeSignature", signature, encodeAbiParameters([
        { name: "ephemeralSignature", type: "bytes" },
        { name: "proof", type: "tuple", components: [ // This matches the ProofOption struct in Solidity
            { name: "optionalEncodedProof", type: "bytes" },
        ]},
    ], [
        signature.ephemeralSignature,
        { optionalEncodedProof: encodedProof }, // Wrap the encoded proof
    ]));

    // Encode the outer Signature struct
    return (
        encodeAbiParameters([
            { name: "ephemeralSignature", type: "bytes" },
            { name: "proof", type: "tuple", components: [ // This matches the ProofOption struct in Solidity
                { name: "optionalEncodedProof", type: "bytes" },
            ]},
        ], [
            signature.ephemeralSignature,
            { optionalEncodedProof: encodedProof }, // Wrap the encoded proof
        ])
    );
}

/**
 * Parameters for calling the Sui ZKLogin Prover service.
 */
interface CallSuiProverParams {
    jwt: string;
    extendedEphemeralPublicKey: bigint;
    expTimestamp: number;
    jwtRandomness: bigint;
    salt: bigint;
    keyClaimName: string; // e.g., "sub"
}

/**
 * Response structure from the Sui ZKLogin Prover service.
 */
interface CallSuiProverResponse {
    proofPoints: { // Groth16 proof points
        a: [string, string, string]; // G1 points
        b: [[string, string], [string, string], [string, string]]; // G2 points
        c: [string, string, string]; // G1 points
    };
    issBase64Details: {
        value: string; // Base64 encoded issuer
        indexMod4: number; // Index of issuer claim in payload mod 4
    };
    headerBase64: string; // Base64 encoded JWT header
};

/**
 * Calls the Sui ZKLogin Prover service to generate the JWT proof part.
 * @param proverUrl - The URL of the prover service.
 * @param params - Parameters required by the prover.
 * @returns The response from the prover service.
 * @throws If the network request or prover service fails.
 */
async function callSuiProver(proverUrl: string, params: CallSuiProverParams): Promise<CallSuiProverResponse> {
    const payload = {
        jwt: params.jwt,
        extendedEphemeralPublicKey: params.extendedEphemeralPublicKey.toString(),
        maxEpoch: params.expTimestamp,
        jwtRandomness: params.jwtRandomness.toString(),
        salt: params.salt.toString(),
        keyClaimName: params.keyClaimName,
    };

    let response: Response;
    try {
        response = await fetch(proverUrl, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
            },
            body: JSON.stringify(payload),
        });
    } catch (error) {
        throw new Error(`Network error calling prover: ${error instanceof Error ? error.message : String(error)}`);
    }

    if (!response.ok) {
        let errorDetails = `Status: ${response.status}`;
        try {
            const errorBody = await response.text();
            errorDetails += `, Body: ${errorBody}`;
        } catch (e) {
            // Ignore error reading response body
        }
        throw new Error(`Prover request failed. ${errorDetails}`);
    }

    try {
        const responseData: CallSuiProverResponse = await response.json();
        return responseData;
    } catch (error) {
        throw new Error(`Failed to parse prover response as JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
}

/**
 * Response containing the generated ZKLogin proof parameters.
 */
interface GenerateZkLoginProofParamsResponse {
    proof: Proof;
    accountIdentifier: Hex;
}

/**
 * Generates the ZKLogin proof parameters required for the `updateAccount` function in the registry.
 * This involves interacting with the Sui prover and generating a Poseidon proof.
 * @param params - Parameters required for proof generation.
 * @returns The generated Proof object.
 * @throws If any step of the proof generation fails.
 */
export async function generateZkLoginProofParams(params: GenerateZkLoginProofParams): Promise<GenerateZkLoginProofParamsResponse> {
    const {
        rpcConfig,
        proverUrl,
        keyPair,
        userSalt,
        expTimestampStep,
        handleGetJwt,
        handleGenerateRandomnessB64,
        zkLoginCompatibilityCircuitWasmPath,
        zkLoginCompatibilityCircuitZkeyPath,
        accountIdentifier: expectedAccountIdentifier, // Renamed for clarity
    } = await parseGenerateZkLoginProofParams(params);

    if (!validateUserSalt(userSalt)) {
        throw new Error("Invalid user salt provided for proof generation.");
    }

    const currentTimestamp = Math.floor(Date.now() / 1000);
    const expTimestamp = currentTimestamp + expTimestampStep;
    const randomness = await handleGenerateRandomnessB64();
    console.log("nonce", keyPair.getPublicKey().toBase64(), expTimestamp, randomness);
    const nonce = generateNonce(keyPair.getPublicKey(), expTimestamp, randomness);

    const jwt = await handleGetJwt(nonce);

    const pubkeyBeBytes = keyPair.getPublicKey().toSuiBytes(); // Get Buffer/Uint8Array
    const pubkeyBe = BigInt(toHex(pubkeyBeBytes)); // Convert to bigint
    const pubkeyBeUpper = pubkeyBe / (2n ** 128n);
    const pubkeyBeLower = pubkeyBe % (2n ** 128n);

    console.log("pubkeyBeBytes", pubkeyBeBytes);

    // Call the Sui prover
    const proverResponse = await callSuiProver(proverUrl, {
        jwt,
        extendedEphemeralPublicKey: BigInt(toHex(keyPair.getPublicKey().toSuiBytes())),
        expTimestamp,
        jwtRandomness: BigInt(randomness),
        salt: userSalt,
        keyClaimName: "sub", // Assuming 'sub' is the standard claim name
    });

    // Validate account identifier derived from prover response
    const derivedAccountIdentifier = generateAccountIdentifier(userSalt, proverResponse.issBase64Details.value);
    if (expectedAccountIdentifier && derivedAccountIdentifier !== expectedAccountIdentifier) {
        console.error("Account identifier mismatch details:", {
            expected: expectedAccountIdentifier,
            derived: derivedAccountIdentifier,
            userSalt: userSalt.toString(),
            issB64: proverResponse.issBase64Details.value,
        });
        throw new Error("Account identifier derived from JWT/salt does not match the expected identifier.");
    }

    const decodedJwtHeader = jwtDecode(jwt, { header: true });
    console.log("decodedJwtHeader", decodedJwtHeader);

    // Extract kid and surrounding parts for the hint
    const decodedJwtHeaderString = JSON.stringify(decodedJwtHeader);
    const match = decodedJwtHeaderString.match(/^(.*)"kid":"([^"]*)"(.*)$/);
    if (!match) {
        throw new Error("Could not extract kid from JWT header");
    }
    const [, beforeKid, kid, afterKid] = match;
    const headerKidHint = { beforeKid, kid, afterKid };

    const modulus = GOOGLE_OAUTH_CERTS.keys.find(key => key.kid === decodedJwtHeader.kid)?.n;
    if (!modulus) {
        throw new Error("Could not find modulus for kid: " + decodedJwtHeader.kid);
    }

    // Prepare inputs for Poseidon proof
    const modulusBytes = Buffer.from(modulus, "base64");
    const packedModulus = convertBase(modulusBytes, 8, RSA_MODULUS_BIT_LEN, 128); // Pack modulus for circuit

    const decodedJwt = jwtDecode(jwt);
    const addressSeed: string = genAddressSeed(
        BigInt(userSalt),
        "sub",
        decodedJwt.sub as string,
        decodedJwt.aud as string
      ).toString();

    const zkLoginHash = poseidonHash([
        pubkeyBeUpper,
        pubkeyBeLower,
        BigInt(addressSeed),
        BigInt(expTimestamp),
        hashAsciiStringToField(proverResponse.issBase64Details.value, MAX_ISS_LEN_B64*8, PACK_WIDTH),
        BigInt(proverResponse.issBase64Details.indexMod4),
        hashAsciiStringToField(proverResponse.headerBase64, MAX_HEADER_LEN*8, PACK_WIDTH),
        hashToField(Array.from(modulusBytes).map(BigInt), 8, RSA_MODULUS_BIT_LEN, PACK_WIDTH), // Use original bytes for zkLoginHash calculation
    ]);

    // Recompute simple hash for consistency check (using packed inputs as the circuit does)
    const simplePoseidonHash = cumulativePoseidonHash([
        pubkeyBeUpper,
        pubkeyBeLower,
        BigInt(addressSeed),
        BigInt(expTimestamp),
        ...convertBase(asciiToBigIntArray(proverResponse.issBase64Details.value), 8, MAX_ISS_LEN_B64*8, PACK_WIDTH),
        BigInt(proverResponse.issBase64Details.indexMod4),
        ...convertBase(asciiToBigIntArray(proverResponse.headerBase64), 8, MAX_HEADER_LEN*8, PACK_WIDTH),
        ...packedModulus, // Use packed modulus for simple hash
    ]);

    // Generate the Poseidon proof using snarkjs
    const poseidonProof = await generateSimplePoseidonProof({
        public: {
            zkLoginHash,
            simplePoseidonHash,
        },
        private: {
            ephemeralPublicKey1: pubkeyBeUpper,
            ephemeralPublicKey2: pubkeyBeLower,
            addressSeed: BigInt(addressSeed),
            maxEpoch: expTimestamp, // Corresponds to expTimestamp
            issuerBase64: proverResponse.issBase64Details.value,
            indexMod4: proverResponse.issBase64Details.indexMod4,
            headerBase64: proverResponse.headerBase64,
            modulus: packedModulus, // Pass packed modulus to the circuit
        },
        zkLoginCompatibilityCircuitWasmPath: zkLoginCompatibilityCircuitWasmPath,
        zkLoginCompatibilityCircuitZkeyPath: zkLoginCompatibilityCircuitZkeyPath,
    });

    // Extract JWT proof parts from the prover response
    const jwtProof = extractJwtProof(zkLoginHash, proverResponse);

    // Construct the final Proof object
    const proof: Proof = {
        poseidonProof,
        jwtProof,
        params: {
            ephemeralPubkey: [pubkeyBeUpper, pubkeyBeLower],
            addressSeed: BigInt(addressSeed),
            issB64: proverResponse.issBase64Details.value,
            issIndexInPayloadMod4: proverResponse.issBase64Details.indexMod4,
            headerB64: proverResponse.headerBase64,
            expTimestamp: BigInt(expTimestamp),
            modulus: packedModulus, // Use packed modulus in the final proof params
            headerKidHint,
        },
    };

    console.log("proof", proof);

    return {
        proof,
        accountIdentifier: derivedAccountIdentifier,
    };
}

/**
 * Generates a ZKLogin signature. If the account needs creation or key rotation (based on expiry or provided keypair mismatch),
 * it generates the necessary ZK proofs. Otherwise, it returns a simple ephemeral signature.
 * @param params - Parameters for signature generation.
 * @returns An object containing the encoded signature and the ephemeral keypair used.
 * @throws If account lookup, proof generation, or signing fails.
 */
export async function generateSignature(params: GenerateSignatureParams): Promise<GenerateSignatureResponse> {
    const {
        rpcConfig,
        registryAddress,
        payload,
        accountIdentifier: paramsAccountIdentifier,
        expTimestampStep,
        keyPair,
        userSalt,
        zkLoginCompatibilityCircuitWasmPath,
        zkLoginCompatibilityCircuitZkeyPath,
        handleGetJwt,
        handleSignMessage,
        handleGenerateRandomnessB64,
    } = await parseGenerateSignatureParams(params);

    let accountIdentifier = paramsAccountIdentifier;

    // 1. Check current account state
    let accountExists = false;
    let expTimestamp = 0;
    let ephAddress: Address = zeroAddress;
    if (accountIdentifier) {
        const currentAccount = await readContract(rpcConfig, {
            address: registryAddress,
            abi: ZK_LOGIN_REGISTRY_ABI,
            functionName: "getAccount",
            args: [accountIdentifier],
        });

        expTimestamp = Number(currentAccount.expTimestamp);
        ephAddress = currentAccount.ephAddress;

        // Account identifier is bytes32(0) if not found
        accountExists = currentAccount.accountIdentifier !== pad('0x');
    }

    const currentTimestamp = Math.floor(Date.now() / 1000);

    // 2. Determine if a new proof is needed
    const shouldCreateNewAccount = (() => {
        if (!accountExists) return true; // Account doesn't exist yet
        if (expTimestamp < currentTimestamp) return true; // Current key expired

        // Check if provided keypair matches the registered one
        const pubkeyHex = toHex(keyPair.getPublicKey().toRawBytes());
        const address = publicKeyToAddress(pubkeyHex);
        if (ephAddress === zeroAddress || address !== ephAddress) return true; // Keypair mismatch

        return false; // Account exists, keypair provided matches and is not expired
    })();

    if (shouldCreateNewAccount) {
        if (!validateUserSalt(userSalt)) {
            throw new Error("Invalid user salt provided or generated.");
        }
    }

    // 4. Generate Ephemeral Signature (always needed)
    const ephemeralSignature = bytesToHex(await handleSignMessage(keyPair, hexToBytes(payload)));

    // 5. Generate Proof (if needed)
    let proof: Proof | undefined = undefined;
    if (shouldCreateNewAccount) {
        const { proof: proofParams, accountIdentifier: derivedAccountIdentifier } = await generateZkLoginProofParams({
            rpcConfig,
            registryAddress, // Pass through, though maybe removable later
            accountIdentifier,
            expTimestampStep,
            keyPair,
            userSalt: userSalt!, // We've ensured userSalt is defined if shouldCreateNewAccount is true
            zkLoginCompatibilityCircuitWasmPath,
            zkLoginCompatibilityCircuitZkeyPath,
            handleGetJwt,
            handleGenerateRandomnessB64,
        });
        proof = proofParams;
    
        if (accountIdentifier && accountIdentifier !== derivedAccountIdentifier) {
            throw new Error(`Account identifier mismatch during proof generation. Expected: ${accountIdentifier}, got: ${derivedAccountIdentifier}`);
        }

        accountIdentifier = derivedAccountIdentifier;
    }

    // 6. Encode Final Signature
    const signature = encodeSignature({
        ephemeralSignature,
        proof, // Will be undefined if no proof was generated
    });

    return {
        signature: signature,
        ephemeralSignature,
        proof,
        keyPair,
        accountIdentifier: accountIdentifier!,
    };
}

/**
 * Extracts the JWT proof components from the Sui Prover response, formatting them for Solidity.
 * Based on https://github.com/iden3/snarkjs/blob/1de7c8a7470c4b10a04fca2cc1037c97767a8211/src/groth16_exportsoliditycalldata.js#L29
 * @param zkLoginHash - The calculated zkLoginHash (public input).
 * @param callSuiProverResponse - The response object from the Sui prover.
 * @returns The formatted JwtProof object.
 */
export function extractJwtProof(zkLoginHash: bigint, callSuiProverResponse: CallSuiProverResponse): JwtProof {
    // Note the reordering of elements in b arrays for Solidity compatibility
    return {
        a: [
            BigInt(callSuiProverResponse.proofPoints.a[0]),
            BigInt(callSuiProverResponse.proofPoints.a[1]),
        ],
        b: [
            [
                BigInt(callSuiProverResponse.proofPoints.b[0][1]), // b[0][1] first
                BigInt(callSuiProverResponse.proofPoints.b[0][0]), // b[0][0] second
            ],
            [
                BigInt(callSuiProverResponse.proofPoints.b[1][1]), // b[1][1] first
                BigInt(callSuiProverResponse.proofPoints.b[1][0]), // b[1][0] second
            ],
        ],
        c: [
            BigInt(callSuiProverResponse.proofPoints.c[0]),
            BigInt(callSuiProverResponse.proofPoints.c[1]),
        ],
        pubSignals: [zkLoginHash],
    };
}

/**
 * Parameters for generating the simple Poseidon proof using snarkjs.
 */
interface GenerateSimplePoseidonProofParams {
    public: {
        zkLoginHash: bigint;
        simplePoseidonHash: bigint;
    };
    private: {
        ephemeralPublicKey1: bigint; // Upper part of pubkeyBE
        ephemeralPublicKey2: bigint; // Lower part of pubkeyBE
        addressSeed: bigint;
        maxEpoch: number; // Corresponds to expTimestamp
        issuerBase64: string;
        indexMod4: number;
        headerBase64: string;
        modulus: bigint[]; // Packed modulus (128-bit chunks)
    };
    zkLoginCompatibilityCircuitWasmPath: string;
    zkLoginCompatibilityCircuitZkeyPath: string;
}

/**
 * Generates the Poseidon proof using snarkjs based on ZKLogin compatibility inputs.
 * @param params - Public and private inputs, and paths to circuit files.
 * @returns The generated PoseidonProof object.
 */
export async function generateSimplePoseidonProof(params: GenerateSimplePoseidonProofParams): Promise<PoseidonProof> {
    // Map private inputs, ensuring strings are passed as strings if needed by the circuit,
    // though usually circuits expect field elements (BigInts).
    // Ensure the names match the circuit's signal names exactly.
    const inputs = {
        // Public inputs
        expectedAllInputsHash: params.public.zkLoginHash,
        expectedSimplePoseidonHash: params.public.simplePoseidonHash,
        // Private inputs
        ephemeralPublicKey1: params.private.ephemeralPublicKey1,
        ephemeralPublicKey2: params.private.ephemeralPublicKey2,
        maxEpoch: params.private.maxEpoch,
        addressSeed: params.private.addressSeed,
        issuerBase64: asciiToBigIntArray(params.private.issuerBase64, MAX_ISS_LEN_B64),
        indexMod4: params.private.indexMod4,
        headerBase64: asciiToBigIntArray(params.private.headerBase64, MAX_HEADER_LEN),
        modulus: params.private.modulus, // Pass the packed modulus array
    };

    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        inputs,
        params.zkLoginCompatibilityCircuitWasmPath,
        params.zkLoginCompatibilityCircuitZkeyPath,
    );

     // Verify public signals match expected (snarkjs should already do this, but good sanity check)
     if (BigInt(publicSignals[0]) !== params.public.zkLoginHash || BigInt(publicSignals[1]) !== params.public.simplePoseidonHash) {
        console.error("Public signals mismatch after proof generation:", {
            expected: [params.public.zkLoginHash.toString(), params.public.simplePoseidonHash.toString()],
            actual: publicSignals,
        });
        throw new Error("Poseidon proof generation resulted in mismatched public signals.");
    }


    // Format the proof for Solidity (note the reordering in b)
    return {
        a: [
            BigInt(proof.pi_a[0]),
            BigInt(proof.pi_a[1]),
        ],
        b: [
            [
                BigInt(proof.pi_b[0][1]), // b[0][1] first
                BigInt(proof.pi_b[0][0]), // b[0][0] second
            ],
            [
                BigInt(proof.pi_b[1][1]), // b[1][1] first
                BigInt(proof.pi_b[1][0]), // b[1][0] second
            ],
        ],
        c: [
            BigInt(proof.pi_c[0]),
            BigInt(proof.pi_c[1]),
        ],
        pubSignals: [params.public.zkLoginHash, params.public.simplePoseidonHash],
    };
}

/**
 * Hashes an ASCII string to a field element using Poseidon.
 * The string is first converted to bytes, padded, packed, and then hashed.
 * @param input - The ASCII string.
 * @param maxSize - The maximum size in bits the input represents (e.g., MAX_ISS_LEN_B64 * 8).
 * @param packWidth - The width in bits for packing (e.g., PACK_WIDTH).
 * @returns The Poseidon hash as a bigint.
 */
export function hashAsciiStringToField(input: string, maxSize: number, packWidth: number): bigint {
    return hashToField(asciiToBigIntArray(input), 8, maxSize, packWidth);
}

/**
 * Hashes an array of field elements (representing bytes) to a single field element using Poseidon.
 * The input array is packed according to the specified widths before hashing.
 * @param input - Array of bigints representing input bytes/elements.
 * @param inputWidth - The width in bits of each element in the input array (e.g., 8 for bytes).
 * @param maxSize - The total maximum size in bits the input represents.
 * @param packWidth - The width in bits for packing before hashing.
 * @returns The Poseidon hash as a bigint.
 */
export function hashToField(input: bigint[], inputWidth: number, maxSize: number, packWidth: number): bigint {
	const packed = convertBase(input, inputWidth, maxSize, packWidth);
	return poseidonHash(packed); // Assumes poseidonHash takes an array of bigints
}

/**
 * Converts an ASCII string to an array of BigInts representing character codes.
 * @param input - The ASCII string.
 * @returns An array of BigInts.
 */
export function asciiToBigIntArray(input: string, padLength: number = 0): bigint[] {
    if (padLength > 0 && padLength < input.length) {
        throw new Error("Pad length must be greater than or equal to input length.");
    }
    const padding = padLength > 0 ? Array(padLength - input.length).fill(0n) : [];
    return input.split("").map((char) => BigInt(char.charCodeAt(0))).concat(padding);
}

/**
 * Converts an array of numbers/bigints from one base/width representation to another,
 * padding to a maximum size and chunking the result. Used for packing circuit inputs.
 * @param input - The input array (bytes, bigints, etc.).
 * @param inputWidth - The width in bits of each element in the input array (e.g., 8 for bytes).
 * @param maxSize - The total maximum size in bits to pad the input to.
 * @param outputWidth - The desired width in bits for each element in the output array (e.g., PACK_WIDTH).
 * @returns An array of BigInts packed into the outputWidth.
 * @throws If the input size exceeds maxSize.
 */
export function convertBase(input: bigint[]|number[]|Uint8Array, inputWidth: number, maxSize: number, outputWidth: number): bigint[] {
    // Ensure inputWidth and outputWidth are multiples of 8 for byte alignment
    if (inputWidth % 8 !== 0 || outputWidth % 8 !== 0) {
        throw new Error("Input and output widths must be multiples of 8.");
    }
    if (maxSize % 8 !== 0) {
        throw new Error("Max size must be a multiple of 8.");
    }

    const inputByteWidth = inputWidth / 8;
    const maxSizeBytes = maxSize / 8;
    const outputByteWidth = outputWidth / 8;

    if (input.length * inputByteWidth > maxSizeBytes) {
        throw new Error(`Input data (${input.length * inputByteWidth} bytes) is longer than max size (${maxSizeBytes} bytes)`);
    }

    // Create a buffer for the full padded size
    const paddedBytes = new Uint8Array(maxSizeBytes);
    paddedBytes.fill(0);

    // Flatten the input into the padded buffer
    let currentOffset = 0;
    for (const value of input) {
        const bytes = toBytes(value, { size: inputByteWidth });
        paddedBytes.set(bytes, currentOffset);
        currentOffset += inputByteWidth;
    }

    // Chunk the padded bytes according to the output width
	return chunkArray(Array.from(paddedBytes), outputByteWidth).map((chunk) => {
        // Convert chunk back to BigInt
        return BigInt(toHex(new Uint8Array(chunk)));
    });
}

/**
 * Computes a cumulative Poseidon hash over an array of BigInts.
 * hash = H(...H(H(0, input[0]), input[1])..., input[n-1])
 * @param input - An array of BigInts.
 * @returns The final cumulative hash as a BigInt.
 */
export function cumulativePoseidonHash(input: bigint[]): bigint {
    let val = 0n; // Start with zero

    for (const el of input) {
        // Ensure element is within field bounds if poseidonHash requires it
        // (Assuming poseidonHash handles values >= modulus correctly)
        val = poseidonHash([val, el]);
    }

    return val;
}

/**
 * Chunks an array into smaller arrays of a specified size.
 * From https://github.com/MystenLabs/ts-sdks/blob/eb91fbaae38f65f8bf7249b778a3c733edf8e612/packages/typescript/src/zklogin/utils.ts#L55
 * @param array - The array to chunk.
 * @param chunk_size - The size of each chunk.
 * @returns An array of chunks.
 */
export function chunkArray<T>(array: T[], chunk_size: number): T[][] {
	const chunks = Array(Math.ceil(array.length / chunk_size));
	const revArray = array.reverse();
	for (let i = 0; i < chunks.length; i++) {
		chunks[i] = revArray.slice(i * chunk_size, (i + 1) * chunk_size).reverse();
	}
	return chunks.reverse();
}

// Export core functions and types
export * from "./utils/constants";
// Export necessary types/interfaces if they need to be used externally
export type {
    GenerateSignatureParams,
    GenerateSignatureResponse,
    GenerateZkLoginProofParams,
    Proof,
    Signature,
    PoseidonProof,
    JwtProof,
    ProofParams,
};


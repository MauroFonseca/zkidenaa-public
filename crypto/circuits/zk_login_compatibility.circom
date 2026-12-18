pragma circom 2.1.6;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/poseidon.circom";

// Recursively computes a Merkle root using Poseidon hash.
// Hashes inputs in chunks of size 'degree'. If the number of inputs
// is <= degree, it computes a single hash. Otherwise, it hashes each
// chunk and recursively calls itself with the resulting hashes.
// n: Number of input signals.
// degree: The number of inputs to hash in each Poseidon call (Merkle tree degree).
template PoseidonMerkleTree(n, degree) {
    assert(n > 0);
    assert(degree > 1); // Degree must be at least 2 for a tree structure

    signal input in[n];
    signal output out;

    if (n <= degree) {
        // Base case: If inputs fit within a single hash, compute it directly.
        component hasher = Poseidon(n);
        for (var i = 0; i < n; i++) {
            hasher.inputs[i] <== in[i];
        }
        out <== hasher.out;
    } else {
        // Recursive case: Chunk, hash, and process the next level.
        var numChunks = (n + degree - 1) \ degree; // Ceiling division

        signal intermediateHashes[numChunks];
        component chunkHashers[numChunks];

        var currentInputIndex = 0;
        for (var i = 0; i < numChunks; i++) {
            var chunkSize;
            // Determine the size of the current chunk (last chunk might be smaller)
            if (currentInputIndex + degree <= n) {
                chunkSize = degree;
            } else {
                chunkSize = n - currentInputIndex;
            }

            // Instantiate Poseidon for the current chunk
            chunkHashers[i] = Poseidon(chunkSize);
            for (var j = 0; j < chunkSize; j++) {
                chunkHashers[i].inputs[j] <== in[currentInputIndex];
                currentInputIndex++;
            }
            intermediateHashes[i] <== chunkHashers[i].out; // Store the hash result
        }

        // Recursively hash the intermediate hashes
        component recursiveHasher = PoseidonMerkleTree(numChunks, degree);
        for(var i = 0; i < numChunks; i++) {
            recursiveHasher.in[i] <== intermediateHashes[i];
        }
        out <== recursiveHasher.out; // Final output is the root of the recursive call
    }
}

// Calculates the number of packed elements needed to store n elements of inWidth bits
// when packing them into elements of packWidth bits each.
function calculatePackedLength(n, inWidth, packWidth) {
    var totalBits = n * inWidth;
    // Ceiling division to ensure we have enough packed elements
    return (totalBits + packWidth - 1) \ packWidth;
}

// Converts n signals of inWidth bits each into a sequence of bits,
// repacks these bits into signals of packWidth bits each (padding if needed),
// and computes the Poseidon hash of the packed signals.
// Equivalent to the Rust `hash_to_field` function.
template HashToField(n, inWidth, packWidth) {
    assert(packWidth > 0);
    signal input in[n];
    signal output out;

    var totalBits = n * inWidth;
    var packedLength = calculatePackedLength(n, inWidth, packWidth);
    
    signal output packed[packedLength];
    
    // 1. Convert inputs to bits
    signal bits[totalBits];
    component num2Bits[n];
    for (var i = 0; i < n; i++) {
        num2Bits[i] = Num2Bits(inWidth);
        num2Bits[i].in <== in[i];
        for (var j = 0; j < inWidth; j++) {
            // big endian
            bits[i * inWidth + j] <== num2Bits[i].out[inWidth -1 -j];
        }
    }

    // 2. Repack bits into packWidth chunks
    component bits2Num[packedLength];
    for (var i = 0; i < packedLength; i++) {
        bits2Num[i] = Bits2Num(packWidth);
        // Process bits in reverse chunks (rchunks)
        // Start from the end of the bits array and work backwards
        for (var j = 0; j < packWidth; j++) {
            var bitPosition = totalBits - 1 - (i * packWidth + j);
            if (bitPosition >= 0) {
                bits2Num[i].in[j] <== bits[bitPosition];
            } else {
                // Pad with 0 if we exceed totalBits
                bits2Num[i].in[j] <== 0;
            }
        }
        packed[packedLength - 1 - i] <== bits2Num[i].out;
    }

    // 3. Compute Poseidon hash of packed elements
    component hasher = PoseidonMerkleTree(packedLength, 16);
    for (var i = 0; i < packedLength; i++) {
        hasher.in[i] <== packed[i];
    }

    out <== hasher.out;
}

// Hashes all inputs to a single field element
template AllInputsHash() {
    // Inputs from the ZkLogin data
    signal input ephemeralPublicKey1; // First part of EPK
    signal input ephemeralPublicKey2; // Second part of EPK
    signal input addressSeed;
    signal input maxEpoch;
    signal input issuerBase64F;
    signal input indexMod4;
    signal input headerBase64F;
    signal input modulusF;
    
    // Output will be the Poseidon hash
    signal output hash;
    
    // Create Poseidon component with 8 inputs
    component poseidon = Poseidon(8);
    
    // Connect all inputs to the Poseidon hash component
    poseidon.inputs[0] <== ephemeralPublicKey1;
    poseidon.inputs[1] <== ephemeralPublicKey2;
    poseidon.inputs[2] <== addressSeed;
    poseidon.inputs[3] <== maxEpoch;
    poseidon.inputs[4] <== issuerBase64F;
    poseidon.inputs[5] <== indexMod4;
    poseidon.inputs[6] <== headerBase64F;
    poseidon.inputs[7] <== modulusF;
    
    // Output the hash
    hash <== poseidon.out;
}

template ZkLoginCompatibility(maxIssuerBase64Length, maxHeaderBase64Length) {
    signal input ephemeralPublicKey1; // First part of EPK
    signal input ephemeralPublicKey2; // Second part of EPK
    signal input addressSeed;
    signal input maxEpoch;

    signal input issuerBase64[maxIssuerBase64Length];
    signal input indexMod4;
    signal input headerBase64[maxHeaderBase64Length];
    signal input modulus[16];

    signal input expectedAllInputsHash;
    signal input expectedSimplePoseidonHash;

    var issuerPackedLength = calculatePackedLength(maxIssuerBase64Length, 8, 248);
    component hashToFieldIssuerBase64 = HashToField(maxIssuerBase64Length, 8, 248);
    for (var i = 0; i < maxIssuerBase64Length; i++) {
        hashToFieldIssuerBase64.in[i] <== issuerBase64[i];
    }

    var headerPackedLength = calculatePackedLength(maxHeaderBase64Length, 8, 248);
    component hashToFieldHeaderBase64 = HashToField(maxHeaderBase64Length, 8, 248);
    for (var i = 0; i < maxHeaderBase64Length; i++) {
        hashToFieldHeaderBase64.in[i] <== headerBase64[i];
    }
    
    // ensure all modulus values are less than 2^128
    for (var i = 0; i < 16; i++) {
        assert(modulus[i] < 2 ** 128);
    }

    component hashToFieldModulus = HashToField(16, 128, 248);
    for (var i = 0; i < 16; i++) {
        hashToFieldModulus.in[i] <== modulus[i];
    }

    component allInputsHash = AllInputsHash();
    allInputsHash.ephemeralPublicKey1 <== ephemeralPublicKey1;
    allInputsHash.ephemeralPublicKey2 <== ephemeralPublicKey2;
    allInputsHash.addressSeed <== addressSeed;
    allInputsHash.maxEpoch <== maxEpoch;
    allInputsHash.issuerBase64F <== hashToFieldIssuerBase64.out;
    allInputsHash.indexMod4 <== indexMod4;
    allInputsHash.headerBase64F <== hashToFieldHeaderBase64.out;
    allInputsHash.modulusF <== hashToFieldModulus.out;

    expectedAllInputsHash === allInputsHash.hash;

    component h1 = Poseidon(2);
    h1.inputs[0] <== 0;
    h1.inputs[1] <== ephemeralPublicKey1;

    component h2 = Poseidon(2);
    h2.inputs[0] <== h1.out;
    h2.inputs[1] <== ephemeralPublicKey2;
    
    component h3 = Poseidon(2);
    h3.inputs[0] <== h2.out;
    h3.inputs[1] <== addressSeed;

    component h4 = Poseidon(2);
    h4.inputs[0] <== h3.out;
    h4.inputs[1] <== maxEpoch;

    var currentHash = h4.out;
    
    // Declare component arrays before the loops
    component h5_i[issuerPackedLength];
    for (var i = 0; i < issuerPackedLength; i++) {
        h5_i[i] = Poseidon(2);
        h5_i[i].inputs[0] <== currentHash;
        h5_i[i].inputs[1] <== hashToFieldIssuerBase64.packed[i];
        currentHash = h5_i[i].out;
    }

    component h6 = Poseidon(2);
    h6.inputs[0] <== currentHash;
    h6.inputs[1] <== indexMod4;

    currentHash = h6.out;
    
    // Declare component array before the loop
    component h7_i[headerPackedLength];
    for (var i = 0; i < headerPackedLength; i++) {
        h7_i[i] = Poseidon(2);
        h7_i[i].inputs[0] <== currentHash;
        h7_i[i].inputs[1] <== hashToFieldHeaderBase64.packed[i];
        currentHash = h7_i[i].out;
    }

    // Declare component array before the loop
    component h8_i[16];
    for (var i = 0; i < 16; i++) {
        h8_i[i] = Poseidon(2);
        h8_i[i].inputs[0] <== currentHash;
        h8_i[i].inputs[1] <== modulus[i];
        currentHash = h8_i[i].out;
    }

    expectedSimplePoseidonHash === currentHash;
}

component main { public [
    expectedAllInputsHash,
    expectedSimplePoseidonHash
] } = ZkLoginCompatibility(224, 248);

/*
INPUT = {
    "expectedAllInputsHash": "",
    "expectedSimplePoseidonHash": ""
}
*/

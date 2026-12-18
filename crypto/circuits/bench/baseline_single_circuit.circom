pragma circom 2.2.3;

include "circomlib/circuits/bitify.circom";
include "circomlib/circuits/sha256/sha256.circom";
include "../vendor/circom-rsa-verify/circuits/rsa_verify.circom";
include "./baseline_commitments.circom";

// Representative single-circuit baseline.
//
// One circuit verifies the RSA-2048/SHA-256 JWT signature and computes the
// zkLogin commitments h1 (Poseidon-8) and h2 (cumulative arity-2 Poseidon).
// It is not the exact Sui circuit. It uses the public circom-rsa-verify
// (RSA-2048 PKCS#1 v1.5) and circomlib SHA-256 building blocks with the same
// parameter sizes as zkLogin.
template SingleCircuit(headerLen, payloadLen) {
    var msgLen = headerLen + 1 + payloadLen;
    var nBits = msgLen * 8;

    signal input jwtHeader[headerLen];
    signal input jwtPayload[payloadLen];
    signal input sign[32];
    signal input modulus64[32];
    signal input ephemeralPublicKey1;
    signal input ephemeralPublicKey2;
    signal input addressSeed;
    signal input maxEpoch;
    signal input issuerBase64[224];
    signal input indexMod4;
    signal input headerBase64[248];
    signal output h1;
    signal output h2;

    component hdrBits[headerLen];
    component payBits[payloadLen];
    signal msgBits[nBits];

    for (var i = 0; i < headerLen; i++) {
        hdrBits[i] = Num2Bits(8);
        hdrBits[i].in <== jwtHeader[i];
        for (var j = 0; j < 8; j++) {
            msgBits[8 * i + j] <== hdrBits[i].out[7 - j];
        }
    }

    for (var j = 0; j < 8; j++) {
        msgBits[8 * headerLen + j] <== ((0x2e >> (7 - j)) & 1);
    }

    for (var i = 0; i < payloadLen; i++) {
        payBits[i] = Num2Bits(8);
        payBits[i].in <== jwtPayload[i];
        for (var j = 0; j < 8; j++) {
            msgBits[8 * (headerLen + 1 + i) + j] <== payBits[i].out[7 - j];
        }
    }

    component sha = Sha256(nBits);
    for (var i = 0; i < nBits; i++) {
        sha.in[i] <== msgBits[i];
    }

    component digest[4];
    for (var i = 0; i < 4; i++) {
        digest[i] = Bits2Num(64);
        for (var j = 0; j < 64; j++) {
            digest[i].in[j] <== sha.out[255 - 64 * i - j];
        }
    }

    component rsa = RsaVerifyPkcs1v15(64, 32, 17, 4);
    for (var i = 0; i < 32; i++) {
        rsa.exp[i] <== (i == 0 ? 65537 : 0);
        rsa.sign[i] <== sign[i];
        rsa.modulus[i] <== modulus64[i];
    }
    for (var i = 0; i < 4; i++) {
        rsa.hashed[i] <== digest[i].out;
    }

    signal modulus128[16];
    for (var i = 0; i < 16; i++) {
        modulus128[i] <== modulus64[2 * i] + modulus64[2 * i + 1] * 18446744073709551616;
    }

    component com = Commitments(224, 248);
    com.ephemeralPublicKey1 <== ephemeralPublicKey1;
    com.ephemeralPublicKey2 <== ephemeralPublicKey2;
    com.addressSeed <== addressSeed;
    com.maxEpoch <== maxEpoch;
    for (var i = 0; i < 224; i++) com.issuerBase64[i] <== issuerBase64[i];
    com.indexMod4 <== indexMod4;
    for (var i = 0; i < 248; i++) com.headerBase64[i] <== headerBase64[i];
    for (var i = 0; i < 16; i++) com.modulus[i] <== modulus128[i];

    h1 <== com.h1;
    h2 <== com.h2;
}

component main = SingleCircuit(36, 556);

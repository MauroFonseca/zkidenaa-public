// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console} from "forge-std/Test.sol";
import {Groth16Verifier as ZkLoginCompatibilityVerifier} from "../src/external/ZkLoginCompatibilityVerifier.sol";
import {Groth16Verifier as ZkLoginVerifier} from "../src/external/ZkLoginVerifier.sol";
import {PoseidonT3} from "../src/external/PoseidonT3.sol";

/// @notice Gas benchmarks for the ZkIdenAA on-chain pipeline (TDSC major revision).
/// @dev Measured with a VALID Groth16 proof for the Compatibility Circuit, generated
///      from the committed zkey (sdk/ts/proving/zk_login_compatibility.zkey) using
///      snarkjs fullprove. The JWT verifier cost is measured with an arbitrary proof
///      (rejected): Groth16 pairing checks dominate the cost and are evaluated before
///      the result, so the measured value reflects the on-chain verification cost.
contract GasBenchmarkTest is Test {
    ZkLoginCompatibilityVerifier internal compatVerifier;
    ZkLoginVerifier internal jwtVerifier;

    // Valid proof for zk_login_compatibility.circom (from committed zkey).
    uint256[2] internal a = [uint256(1637985800343999972885581619218444393539770743268634957745220855018133664832), uint256(7963433892062543824025591159645421470396133698139982831145926152265294862449)];
    uint256[2][2] internal b = [
        [uint256(5960246361781889663393308982108737195994240777121645109834622836285098023323), uint256(14238505589685376961859563509335725926759925923351905071142689829537481976292)],
        [uint256(16049159668738073455127887465998255092082871164143970035307285754032679688656), uint256(4768333766771911424117088748034162533516929251057968355765151243550217816394)]
    ];
    uint256[2] internal c = [uint256(10880429059672982468697844060937683747079164013869952665277500984660851167637), uint256(10932426018300305119564686025525789738329023049846843159928717954260346812482)];
    uint256[2] internal pubSignals = [uint256(20560443802224915134204345820725584833092497502893780859818092520985695846574), uint256(1186286992967344184810637590777290379785851132319547247267780331366729647993)];

    function setUp() public {
        compatVerifier = new ZkLoginCompatibilityVerifier();
        jwtVerifier = new ZkLoginVerifier();
    }

    function testCompatibilityProofVerifies() public {
        assertTrue(compatVerifier.verifyProof(a, b, c, pubSignals), "compatibility proof must verify against the deployed verifier");
    }

    function testCompatibilityProofGas() public {
        assertTrue(compatVerifier.verifyProof(a, b, c, pubSignals));
        uint256 start = gasleft();
        compatVerifier.verifyProof(a, b, c, pubSignals);
        console.log("ZkLoginCompatibilityVerifier.verifyProof gas:", start - gasleft());
    }

    function testJwtProofGas() public {
        // Arbitrary proof -> rejected; gas reflects the Groth16 pairing check.
        uint256[2] memory a2 = a;
        uint256[2][2] memory b2 = b;
        uint256[2] memory c2 = c;
        uint256[1] memory pub = [pubSignals[0]];
        bool ok = jwtVerifier.verifyProof(a2, b2, c2, pub);
        assertFalse(ok, "arbitrary proof must be rejected by the JWT verifier");
        uint256 start = gasleft();
        jwtVerifier.verifyProof(a2, b2, c2, pub);
        console.log("ZkLoginVerifier.verifyProof gas (rejected):", start - gasleft());
    }

    function testPoseidonT3HashGas() public view {
        uint256[2] memory inp = [uint256(1), uint256(2)];
        uint256 start = gasleft();
        PoseidonT3.hash(inp);
        console.log("PoseidonT3.hash (single H2 permutation) gas:", start - gasleft());
    }

    function testH2cumOnChainGas() public view {
        // n_c = number of H2(arity-2) invocations in the on-chain recomputation of
        // _simplePoseidonHash: epk0, epk1, addressSeed, expTimestamp, packed issuer (8),
        // indexMod4, packed header (8), modulus limbs (16) = 37 invocations.
        uint256 nc = 37;
        uint256 digest = 0;
        uint256 start = gasleft();
        for (uint256 i = 0; i < nc; i++) {
            digest = PoseidonT3.hash([digest, uint256(i)]);
        }
        console.log("H2^cum on-chain gas (n_c = 37):", start - gasleft());
        assert(digest != 0);
    }

    function testDualVerificationTotalGas() public {
        assertTrue(compatVerifier.verifyProof(a, b, c, pubSignals));
        uint256 start = gasleft();
        compatVerifier.verifyProof(a, b, c, pubSignals);
        uint256 nc = 37;
        uint256 digest = 0;
        for (uint256 i = 0; i < nc; i++) {
            digest = PoseidonT3.hash([digest, uint256(i)]);
        }
        uint256 total = start - gasleft();
        console.log("Compat verification + H2^cum (n_c=37) gas:", total);
        assert(digest != 0);
    }
}
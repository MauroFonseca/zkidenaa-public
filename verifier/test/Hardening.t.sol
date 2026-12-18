// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {
    ZkLogin,
    ZkLoginBN254,
    ZkLoginProof,
    ZkLoginErrors,
    ZkLoginIssuer,
    IZkLoginJwtProofVerifier,
    IZkLoginPoseidonProofVerifier,
    IZkLoginJwkOracle
} from "../src/ZkLogin.sol";
import {ZkLoginRegistry} from "../src/ZkLoginRegistry.sol";
import {PoseidonT3} from "../src/external/PoseidonT3.sol";

/// @dev Exposes the internal library functions under test as external calls.
contract Harness {
    using ZkLoginProof for ZkLogin.Proof;

    function bounds(uint256 v) external pure {
        ZkLoginBN254.assertBounds(v);
    }

    function canonical(string calldata issB64, uint8 idx) external pure returns (string memory) {
        return ZkLoginIssuer.canonical(issB64, idx);
    }

    function validate(ZkLogin.Proof calldata proof) external view {
        proof.validateCalldata();
    }
}

contract MockJwt is IZkLoginJwtProofVerifier {
    function verifyProof(uint256[2] memory, uint256[2][2] memory, uint256[2] memory, uint256[1] memory)
        external
        pure
        returns (bool)
    {
        return true;
    }
}

contract MockPoseidon is IZkLoginPoseidonProofVerifier {
    function verifyProof(uint256[2] memory, uint256[2][2] memory, uint256[2] memory, uint256[2] memory)
        external
        pure
        returns (bool)
    {
        return true;
    }
}

contract MockOracle is IZkLoginJwkOracle {
    function getModulus(string memory, string memory) external pure returns (uint256[] memory modulus, bool found) {
        modulus = new uint256[](16);
        for (uint256 i = 0; i < 16; i++) modulus[i] = i + 1;
        found = true;
    }
}

contract HardeningTest is Test {
    // BN254 scalar field order r.
    uint256 internal constant R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 internal constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    string internal constant ISS_GOOGLE_B64 = "yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC";
    string internal constant HEADER_B64 = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImFiYyIsInR5cCI6IkpXVCJ9";

    Harness internal h;
    ZkLoginRegistry internal registry;

    function setUp() public {
        vm.warp(1_700_000_000);
        h = new Harness();
        registry = new ZkLoginRegistry(new MockOracle(), new MockJwt(), new MockPoseidon());
    }

    // ---------- MAJOR-2: BN254 bound ----------

    function testBoundsRejectsScalarFieldOrder() public {
        vm.expectRevert(abi.encodeWithSelector(ZkLoginErrors.BN254ValueOutOfBounds.selector, R));
        h.bounds(R);
    }

    function testBoundsAcceptsLargestFieldElement() public view {
        h.bounds(R - 1);
    }

    function testAddressSeedAboveFieldOrderIsRejected() public {
        ZkLogin.Proof memory p = _proof(777, block.timestamp + 1000, 0x02, 12345);
        p.params.addressSeed = 12345 + R;
        bytes memory data = abi.encodeCall(Harness.validate, (p));
        (bool ok,) = address(h).staticcall(data);
        assertFalse(ok, "addressSeed + r must be rejected");
    }

    function testPoseidonAliasesValuesAboveR() public pure {
        // Documents why the bound must be r: s and s + r hash identically.
        uint256 s = 12345;
        assertEq(PoseidonT3.hash([uint256(0), s]), PoseidonT3.hash([uint256(0), s + R]));
    }

    // ---------- MAJOR-3: canonical issuer ----------

    function testCanonicalGoogleFromMod4One() public view {
        assertEq(h.canonical(ISS_GOOGLE_B64, 1), "https://accounts.google.com");
    }

    function testCanonicalGoogleFromMod4Two() public view {
        // Same issuer, payload shifted by one byte before the "iss" claim.
        assertEq(
            h.canonical("wiaXNzIjoiaHR0cHM6Ly9hY2NvdW50cy5nb29nbGUuY29tIiw", 2),
            "https://accounts.google.com"
        );
    }

    function testCanonicalMicrosoftFromMod4Zero() public view {
        assertEq(
            h.canonical("ImlzcyI6Imh0dHBzOi8vbG9naW4ubWljcm9zb2Z0b25saW5lLmNvbS9jb21tb24vdjIuMCIs", 0),
            "https://login.microsoftonline.com/common/v2.0"
        );
    }

    function testCanonicalRejectsInvalidIndex() public {
        vm.expectRevert();
        h.canonical(ISS_GOOGLE_B64, 4);
    }

    // ---------- MAJOR-1: statement replay ----------

    /// @dev Builds a proof for the public key sign * G (prefix 0x02 or 0x03), with the
    ///      simple Poseidon hash learned from the contract's own revert.
    function _proof(uint256 h1, uint256 exp, uint8 prefix, uint256 seed)
        internal
        view
        returns (ZkLogin.Proof memory p)
    {
        // Sui encoding: 0x01 || prefix || x (34 bytes). Split into the two 128-bit limbs
        // without building the 272-bit integer, which does not fit in uint256.
        uint256 upper = (uint256(1) << 136) | (uint256(prefix) << 128) | (GX >> 128);
        uint256 lower = GX & ((uint256(1) << 128) - 1);
        p.params.ephemeralPubkey = [upper, lower];
        p.params.addressSeed = seed;
        p.params.issB64 = ISS_GOOGLE_B64;
        p.params.issIndexInPayloadMod4 = 1;
        p.params.headerB64 = HEADER_B64;
        p.params.expTimestamp = uint64(exp);
        p.params.modulus = new uint256[](16);
        for (uint256 i = 0; i < 16; i++) p.params.modulus[i] = i + 1;
        p.params.headerKidHint = ZkLogin.JwtHeaderKidHint({
            beforeKid: '{"alg":"RS256",', kid: "abc", afterKid: ',"typ":"JWT"}'
        });
        p.jwtProof.pubSignals[0] = h1;
        p.poseidonProof.pubSignals[0] = h1;
        p.poseidonProof.pubSignals[1] = _expectedSimpleHash(p);
    }

    function _expectedSimpleHash(ZkLogin.Proof memory p) internal view returns (uint256) {
        // validateCalldata reverts with (expected, actual); read the expected value.
        bytes memory data = abi.encodeCall(Harness.validate, (p));
        (bool ok, bytes memory ret) = address(h).staticcall(data);
        assertFalse(ok, "probe must revert");
        bytes memory args = new bytes(ret.length - 4);
        for (uint256 i = 0; i < args.length; i++) args[i] = ret[i + 4];
        (uint256 expected,) = abi.decode(args, (uint256, uint256));
        return expected;
    }

    function testStatementCannotBeReplayedAfterRotation() public {
        uint256 exp = block.timestamp + 1000;
        ZkLogin.Proof memory first = _proof(777, exp, 0x02, 12345);
        registry.updateAccount(first);

        // Rotation to -G (prefix 0x03) installs a new session.
        ZkLogin.Proof memory second = _proof(888, exp, 0x03, 12345);
        registry.updateAccount(second);

        // The old, still unexpired statement must not overwrite the rotated session.
        bytes32 statement = keccak256(abi.encode(first.poseidonProof.pubSignals));
        vm.expectRevert(abi.encodeWithSelector(ZkLoginErrors.ProofAlreadyUsed.selector, statement));
        registry.updateAccount(first);
    }

    function _encodeSig(bytes memory ecdsa, bytes memory embeddedProof) internal pure returns (bytes memory) {
        bytes memory enc = abi.encode(ZkLogin.Signature({
            ephemeralSignature: ecdsa,
            proof: ZkLogin.ProofOption({optionalEncodedProof: embeddedProof})
        }));
        // The registry reads the struct content, without the leading offset word.
        bytes memory out = new bytes(enc.length - 32);
        for (uint256 i = 0; i < out.length; i++) out[i] = enc[i + 32];
        return out;
    }

    function testAuthorizeSignatureChecksKeyAndForbidsEmbeddedProof() public {
        uint256 exp = block.timestamp + 1000;
        registry.updateAccount(_proof(777, exp, 0x02, 12345));
        bytes32 hash = keccak256("userOp");
        bytes32 id = keccak256(abi.encode(uint256(12345), "https://accounts.google.com"));

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, hash);
        bytes memory good = _encodeSig(abi.encodePacked(r, s, v), "");
        assertEq(
            registry.authorizeSignature(ZkLogin.AccountIdentifier.wrap(id), good, hash),
            uint64(exp),
            "valid session signature must return expiry"
        );

        (v, r, s) = vm.sign(2, hash);
        bytes memory wrongKey = _encodeSig(abi.encodePacked(r, s, v), "");
        vm.expectPartialRevert(ZkLoginErrors.InvalidEphemeralSignatureSigner.selector);
        registry.authorizeSignature(ZkLogin.AccountIdentifier.wrap(id), wrongKey, hash);

        (v, r, s) = vm.sign(1, hash);
        bytes memory withProof = _encodeSig(abi.encodePacked(r, s, v), hex"01");
        vm.expectRevert(ZkLoginErrors.InvalidEphemeralSignature.selector);
        registry.authorizeSignature(ZkLogin.AccountIdentifier.wrap(id), withProof, hash);
    }

    function testExpiredStatementIsRejected() public {
        ZkLogin.Proof memory p = _proof(777, block.timestamp - 1, 0x02, 12345);
        vm.expectRevert(
            abi.encodeWithSelector(
                ZkLoginErrors.ExpiredEphAddress.selector, uint64(block.timestamp - 1), uint64(block.timestamp)
            )
        );
        registry.updateAccount(p);
    }
}

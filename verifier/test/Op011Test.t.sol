// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console} from "forge-std/Test.sol";
import {KernelZkLoginSigner} from "../src/integrations/kernel/KernelZkLoginSigner.sol";
import {ZkLogin, IZkLoginRegistry} from "../src/ZkLogin.sol";
import {PackedUserOperation} from "kernel/interfaces/PackedUserOperation.sol";

contract MockRegistry {
    function authorizeSignature(ZkLogin.AccountIdentifier, bytes calldata, bytes32)
        external
        pure
        returns (uint64)
    {
        return 1_800_000_000;
    }

    function processSignatureCalldataBytes(
        ZkLogin.AccountIdentifier,
        bytes calldata,
        bytes32
    ) external pure returns (bool) {
        return true;
    }

    function getAccount(ZkLogin.AccountIdentifier) external pure returns (ZkLogin.Account memory account) {
        account.expTimestamp = 1_800_000_000;
    }
}

contract Op011Test is Test {
    KernelZkLoginSigner internal signer;
    MockRegistry internal registry;

    function setUp() public {
        registry = new MockRegistry();
        signer = new KernelZkLoginSigner(IZkLoginRegistry(address(registry)));
    }

    function buildUserOp(bytes memory signature) internal view returns (PackedUserOperation memory op) {
        op.sender = address(0xBEEF);
        op.nonce = 0;
        op.initCode = "";
        op.callData = "";
        op.accountGasLimits = bytes32(0);
        op.preVerificationGas = 0;
        op.gasFees = bytes32(0);
        op.paymasterAndData = "";
        op.signature = signature;
    }

    function testOp011RejectsNonWordAlignedSignature() public {
        PackedUserOperation memory op = buildUserOp(hex"abcd"); // 2 bytes, not multiple of 32
        vm.expectRevert(bytes("KernelZkLoginSigner: signature not word-aligned"));
        signer.validateUserOp(op, bytes32(0));
    }

    function testOp011RejectsBadPadding() public {
        // 32 bytes, lowest byte non-zero -> trailing 6 bytes not zero.
        PackedUserOperation memory op = buildUserOp(abi.encodePacked(bytes32(uint256(1))));
        vm.expectRevert(bytes("KernelZkLoginSigner: invalid signature padding"));
        signer.validateUserOp(op, bytes32(0));
    }

    function testOp011IgnoresLeadingBytes() public {
        // Only the trailing 6 bytes are constrained; a set leading byte is allowed.
        PackedUserOperation memory op = buildUserOp(abi.encodePacked(bytes32(uint256(1) << 248)));
        uint256 result = signer.validateUserOp(op, bytes32(0));
        assertEq(result, 1, "uninstalled wallet must return SIG_VALIDATION_FAILED");
    }

    function testOp011AcceptsWellPaddedSignature() public {
        // 32 bytes with zero trailing bytes -> must not revert (returns FAILED since
        // the wallet has no account identifier installed).
        PackedUserOperation memory op = buildUserOp(abi.encodePacked(bytes32(0)));
        uint256 result = signer.validateUserOp(op, bytes32(0));
        assertEq(result, 1, "uninstalled wallet must return SIG_VALIDATION_FAILED");
    }

    function testValidateUserOpReturnsValidUntil() public {
        // Install a non-zero account identifier for the sender. The mapping is the
        // first storage variable in KernelZkLoginSigner.
        bytes32 slot = keccak256(abi.encode(address(0xBEEF), uint256(0)));
        vm.store(address(signer), slot, bytes32(uint256(1)));

        PackedUserOperation memory op = buildUserOp(abi.encodePacked(bytes32(0)));
        vm.prank(address(0xBEEF));
        uint256 result = signer.validateUserOp(op, bytes32(0));

        // MockRegistry returns a realistic timestamp. The module must return it
        // in the validUntil field (bits 160..207), with a zero aggregator and
        // a zero validAfter.
        assertEq(uint160(result), 0, "aggregator must be zero");
        assertEq(uint48(result >> 160), 1_800_000_000, "validUntil not packed");
        assertEq(uint48(result >> 208), 0, "validAfter must be zero");
    }
}
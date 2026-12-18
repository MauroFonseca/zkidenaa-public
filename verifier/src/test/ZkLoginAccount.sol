// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PackedUserOperation} from "kernel/interfaces/PackedUserOperation.sol";

interface IKernelZkLoginSigner {
    function onInstall(bytes calldata data) external payable;
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        payable
        returns (uint256);
}

/// @notice Minimal ERC-4337 account used to exercise the deployed KernelZkLoginSigner.
/// @dev This is a test harness, not a production account. `install` is permissionless
///      because the signer itself refuses a second install.
contract ZkLoginAccount {
    address public constant ENTRYPOINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address public immutable signer;

    constructor(address _signer) {
        signer = _signer;
    }

    function install(bytes calldata proof) external {
        IKernelZkLoginSigner(signer).onInstall(proof);
    }

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256)
    {
        require(msg.sender == ENTRYPOINT, "not entrypoint");
        uint256 validationData = IKernelZkLoginSigner(signer).validateUserOp(userOp, userOpHash);
        if (missingAccountFunds > 0) {
            (bool ok,) = msg.sender.call{value: missingAccountFunds}("");
            require(ok, "pay failed");
        }
        return validationData;
    }

    function ping() external {
        require(msg.sender == ENTRYPOINT, "not entrypoint");
    }

    receive() external payable {}
}

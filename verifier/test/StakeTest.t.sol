// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ZkLoginRegistry, IEntryPointStake} from "../src/ZkLoginRegistry.sol";
import {
    IZkLoginJwkOracle,
    IZkLoginJwtProofVerifier,
    IZkLoginPoseidonProofVerifier
} from "../src/ZkLogin.sol";

contract MockEntryPoint is IEntryPointStake {
    address public lastCaller;
    uint256 public lastValue;
    uint32 public lastDelay;
    bool public unlocked;
    address public withdrawnTo;

    function addStake(uint32 unstakeDelaySec) external payable {
        lastCaller = msg.sender;
        lastValue = msg.value;
        lastDelay = unstakeDelaySec;
    }

    function unlockStake() external {
        unlocked = true;
    }

    function withdrawStake(address payable withdrawAddress) external {
        withdrawnTo = withdrawAddress;
    }
}

contract StakeTest is Test {
    ZkLoginRegistry internal registry;
    MockEntryPoint internal entryPoint;

    function setUp() public {
        registry = new ZkLoginRegistry(
            IZkLoginJwkOracle(address(0)),
            IZkLoginJwtProofVerifier(address(0)),
            IZkLoginPoseidonProofVerifier(address(0))
        );
        entryPoint = new MockEntryPoint();
        vm.deal(address(this), 1 ether);
    }

    function testAddStakeForwardsValueAndCaller() public {
        registry.addStake{value: 0.5 ether}(address(entryPoint), 86_400);
        assertEq(entryPoint.lastCaller(), address(registry));
        assertEq(entryPoint.lastValue(), 0.5 ether);
        assertEq(entryPoint.lastDelay(), 86_400);
    }

    function testAddStakeRejectsNonOwner() public {
        vm.expectRevert();
        vm.prank(address(0xBEEF));
        registry.addStake{value: 0.1 ether}(address(entryPoint), 86_400);
    }

    function testOnlyOwnerCanUnlockAndWithdraw() public {
        registry.addStake{value: 0.5 ether}(address(entryPoint), 86_400);
        registry.unlockStake(address(entryPoint));
        assertTrue(entryPoint.unlocked());
        registry.withdrawStake(address(entryPoint), payable(address(0xCAFE)));
        assertEq(entryPoint.withdrawnTo(), address(0xCAFE));

        vm.expectRevert();
        vm.prank(address(0xBEEF));
        registry.unlockStake(address(entryPoint));
    }
}

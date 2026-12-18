// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console} from "forge-std/Test.sol";
import {PoseidonT9} from "./PoseidonT9.sol";

/// @notice Direct Poseidon-8 (t=9) on-chain baseline (R2-1 / R4-M3 / C10).
/// @dev Reports the gas of a single arity-8 permutation and, via --gas-report,
///      the deployment cost implied by its runtime bytecode.
contract BaselinePoseidon8Test is Test {
    function testPoseidonT9SinglePermutationGas() public {
        uint256[8] memory inp = [uint256(1), 2, 3, 4, 5, 6, 7, 8];
        uint256 start = gasleft();
        uint256 h = PoseidonT9.hash(inp);
        console.log("PoseidonT9.hash (8 inputs, 1 permutation) gas:", start - gasleft());
        assertTrue(h != 0, "hash must be non-zero");
    }

    function testPoseidonT9FullHashToFieldGas() public {
        // HashToField over 8 packed elements (the minimum on-chain re-commitment)
        // via the direct t=9 permutation: 8 inputs -> 1 permutation.
        uint256[8] memory inp = [uint256(1), 2, 3, 4, 5, 6, 7, 8];
        uint256 start = gasleft();
        PoseidonT9.hash(inp);
        console.log("Direct H8 (8 field elements) gas:", start - gasleft());
    }
}
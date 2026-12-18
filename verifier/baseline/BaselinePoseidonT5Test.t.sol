// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import {Test, console} from "forge-std/Test.sol";
import {PoseidonT5} from "./PoseidonT5.sol";

/// @notice Poseidon-4 (t=5) alternative: gas per permutation and for the full
///         37-element on-chain re-commitment (10 arity-4 permutations).
contract BaselinePoseidonT5Test is Test {
    function testPoseidonT5SingleGas() public {
        uint256[4] memory inp = [uint256(1), 2, 3, 4];
        uint256 start = gasleft();
        PoseidonT5.hash(inp);
        console.log("PoseidonT5.hash (4 inputs) gas:", start - gasleft());
    }
    function testPoseidonT5Full37() public {
        // 37 field elements with arity-4: 9 full + 1 partial permutation
        uint256 start = gasleft();
        uint256 h = 0;
        uint256[4] memory inp;
        for (uint256 i = 0; i < 9; i++) {
            inp[0] = h; inp[1] = uint256(4*i+1); inp[2] = uint256(4*i+2); inp[3] = uint256(4*i+3);
            h = PoseidonT5.hash(inp);
        }
        inp[0] = h; inp[1] = uint256(37); inp[2] = 0; inp[3] = 0;
        h = PoseidonT5.hash(inp);
        console.log("H4^cum 37 elements (10 perms) gas:", start - gasleft());
        assertTrue(h != 0);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Script.sol";
import {ZkLoginRegistry} from "../src/ZkLoginRegistry.sol";
import {PermissionedJwkOracle} from "../src/oracle/PermissionedJwkOracle.sol";
import {KernelZkLoginSigner} from "../src/integrations/kernel/KernelZkLoginSigner.sol";
import {Groth16Verifier as ZkLoginVerifier} from "../src/external/ZkLoginVerifier.sol";
import {Groth16Verifier as ZkLoginCompatibilityVerifier} from "../src/external/ZkLoginCompatibilityVerifier.sol";
import {IZkLoginJwtProofVerifier, IZkLoginPoseidonProofVerifier} from "../src/ZkLogin.sol";

/// @notice Deployment for L2 testnets (Arbitrum Sepolia / Base Sepolia) with
///         multi-provider JWK support (Google + Microsoft Entra).
/// @dev Usage (see ROADMAP_6_MESES.md for the full L2 measurement guide):
///   forge script script/DeployL2.s.sol --rpc-url <L2_RPC> --broadcast
///   -v (Arbitrum Sepolia RPC: https://sepolia-rollup.arbitrum.io/rpc,
///   Base Sepolia RPC: https://sepolia.base.org)
///   Measure the setup gas from the broadcast receipt (forge script prints
///   total gas used) and record the deployed addresses for the registry.
contract DeployL2 is Script {
    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployerAddress = vm.addr(deployerPrivateKey);

        vm.startBroadcast(deployerPrivateKey);

        // Deploy verifiers
        ZkLoginVerifier jwtVerifier = new ZkLoginVerifier();
        ZkLoginCompatibilityVerifier poseidonVerifier = new ZkLoginCompatibilityVerifier();

        // Deploy JWK Oracle with deployer as owner
        PermissionedJwkOracle jwkOracle = new PermissionedJwkOracle(deployerAddress);

        // Deploy ZkLogin Registry with the verifiers and oracle
        ZkLoginRegistry registry = new ZkLoginRegistry(
            jwkOracle,
            IZkLoginJwtProofVerifier(address(jwtVerifier)),
            IZkLoginPoseidonProofVerifier(address(poseidonVerifier))
        );

        // Deploy Kernel ZkLogin Signer
        KernelZkLoginSigner kernelSigner = new KernelZkLoginSigner(registry);

        _setGoogleJwk(jwkOracle);
        _setMicrosoftJwk(jwkOracle);

        // Log deployed contract addresses
        console.log("Deployed contracts:");
        console.log("ZkLoginVerifier (JWT):", address(jwtVerifier));
        console.log("ZkLoginCompatibilityVerifier (Poseidon):", address(poseidonVerifier));
        console.log("PermissionedJwkOracle:", address(jwkOracle));
        console.log("ZkLoginRegistry:", address(registry));
        console.log("KernelZkLoginSigner:", address(kernelSigner));

        vm.stopBroadcast();
    }

    function _setGoogleJwk(PermissionedJwkOracle jwkOracle) internal {
        uint256[] memory modulus = new uint256[](16);
        modulus[0] = 239070026661196761689575558467621107342;
        modulus[1] = 333609850427468959995329910438755405393;
        modulus[2] = 287310136046357714601131795183817852845;
        modulus[3] = 297548239486549975161089435529966795973;
        modulus[4] = 267045704724581545526489483279747347153;
        modulus[5] = 291431384196290744892094739876203709037;
        modulus[6] = 227024830873737251683605311661022675531;
        modulus[7] = 5206394377124523483846639688083837954;
        modulus[8] = 306100088528892313811168626553208354974;
        modulus[9] = 9397032007423664437163996152257210766;
        modulus[10] = 264642006053277423572588639882185203099;
        modulus[11] = 91592262988448547807785189477855862877;
        modulus[12] = 266273390582516739352597495002011682046;
        modulus[13] = 268191080717311081072797034042688835898;
        modulus[14] = 322061637547083305691380311953168384581;
        modulus[15] = 107870583800947786251359753383326437409;
        jwkOracle.setModulus(
            "yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC", "bb43469594451820148b339c588aede305103919", modulus
        );
    }

    function _setMicrosoftJwk(PermissionedJwkOracle jwkOracle) internal {
        uint256[] memory modulus = new uint256[](16);
        modulus[0] = 257433730491280579878630272609615654723;
        modulus[1] = 187415506779433496113507855854075233644;
        modulus[2] = 106345277699340524514121805348060701718;
        modulus[3] = 286701085845175650905851901059803790185;
        modulus[4] = 189691433284777806282183038975221324673;
        modulus[5] = 102102129809134782929457507903349954111;
        modulus[6] = 107602741679939965834877533178077268994;
        modulus[7] = 331165239853511829354270064590091236780;
        modulus[8] = 281394408426625799765939247395674350777;
        modulus[9] = 216822860001499768926420392739070167273;
        modulus[10] = 160435352881335421436196258865768250638;
        modulus[11] = 237227999875030107452212157303144359595;
        modulus[12] = 206446623461114335089814046160360673404;
        modulus[13] = 76667655446554874128751095109133481428;
        modulus[14] = 91267306034489140229987859797598030149;
        modulus[15] = 197119244434726522702476502708882250187;
        jwkOracle.setModulus(
            "ImlzcyI6Imh0dHBzOi8vbG9naW4ubWljcm9zb2Z0b25saW5lLmNvbS9jb21tb24vdjIuMCIs",
            "sa3RgZQ_nZNVheAokCVqxY_8Cr4",
            modulus
        );
    }
}
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Script.sol";
import {ZkLoginRegistry} from "../src/ZkLoginRegistry.sol";
import {PermissionedJwkOracle} from "../src/oracle/PermissionedJwkOracle.sol";
import {KernelZkLoginSigner} from "../src/integrations/kernel/KernelZkLoginSigner.sol";
import {Groth16Verifier as ZkLoginVerifier} from "../src/external/ZkLoginVerifier.sol";
import {Groth16Verifier as ZkLoginCompatibilityVerifier} from "../src/external/ZkLoginCompatibilityVerifier.sol";
import {IZkLoginJwtProofVerifier, IZkLoginPoseidonProofVerifier} from "../src/ZkLogin.sol";

contract DeployScript is Script {
    // get all modulus in https://www.googleapis.com/oauth2/v3/certs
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

        // Set JWK entry in the oracle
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

        // Log deployed contract addresses
        console.log("Deployed contracts:");
        console.log("ZkLoginVerifier (JWT):", address(jwtVerifier));
        console.log("ZkLoginCompatibilityVerifier (Poseidon):", address(poseidonVerifier));
        console.log("PermissionedJwkOracle:", address(jwkOracle));
        console.log("ZkLoginRegistry:", address(registry));
        console.log("KernelZkLoginSigner:", address(kernelSigner));

        vm.stopBroadcast();
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {ECDSA} from "solady/utils/ECDSA.sol";
import {Base64} from "solady/utils/Base64.sol";
import {PoseidonT3} from "./external/PoseidonT3.sol";

/**
 * @title ZkLoginErrors
 * @notice Collection of error definitions used throughout the ZkLogin system
 */
library ZkLoginErrors {
    /// @notice Thrown when an ephemeral address has expired
    error ExpiredEphAddress(uint64 expTimestamp, uint64 currentTimestamp); // 0x441aaff8
    /// @notice Thrown when a JWT proof verification fails
    error InvalidJwtProof(); // 0x8bfc4419
    /// @notice Thrown when a Poseidon proof verification fails
    error InvalidPoseidonProof(); // 0x5d6f11fb
    /// @notice Thrown when a Poseidon proof zkLogin hash doesn't match
    error InvalidPoseidonProofZkLoginHash(uint256 expected, uint256 actual); // 0x5a90eecd
    /// @notice Thrown when a Poseidon proof simple hash doesn't match
    error InvalidPoseidonProofSimpleHash(uint256 expected, uint256 actual); // 0x596a3b63
    /// @notice Thrown when account identifiers don't match
    error InvalidAccountIdentifier(
        ZkLogin.AccountIdentifier newAccountIdentifier, ZkLogin.AccountIdentifier oldAccountIdentifier
    ); // 0x7cc8a142
    /// @notice Thrown when an ephemeral signature is invalid
    error InvalidEphemeralSignature(); // 0x36ab6d51
    /// @notice Thrown when the signer of an ephemeral signature doesn't match the expected address
    error InvalidEphemeralSignatureSigner(address expected, address actual); // 0xafa05cbb
    /// @notice Thrown when the ephemeral public key in proof params is invalid
    error InvalidProofParamsEphemeralPubkey(uint256[2] ephemeralPubkey); // 0x373541cc
    /// @notice Thrown when the address seed in proof params is invalid
    error InvalidProofParamsAddressSeed(uint256 addressSeed); // 0xf9e4f03e
    /// @notice Thrown when the issuer base64 string in proof params is invalid
    error InvalidProofParamsIssB64(string issB64); // 0x0d855593
    /// @notice Thrown when the issuer index in payload mod 4 is invalid
    error InvalidProofParamsIssIndexInPayloadMod4(uint8 issIndexInPayloadMod4); // 0x56eee244
    /// @notice Thrown when the header base64 string in proof params is invalid
    error InvalidProofParamsHeaderB64(string headerB64); // 0xf5247fc5
    /// @notice Thrown when the expiration timestamp in proof params is invalid
    error InvalidProofParamsExpTimestamp(uint64 expTimestamp); // 0x33f2a683
    /// @notice Thrown when the modulus value in proof params is invalid
    error InvalidProofParamsModulusValue(uint256 index, uint256 value); // 0x68158464
    /// @notice Thrown when the modulus length in proof params is invalid
    error InvalidProofParamsModulusLength(uint256 length); // 0xfed083ad
    /// @notice Thrown when the modulus doesn't match the oracle JWK
    error InvalidProofParamsModulusMismatch(); // 0x06e0283c
    /// @notice Unknown provider
    error UnknownProvider(string issB64, string kid); // 0xfdad18d7
    /// @notice Thrown when unwrapping a proof option that is None
    error ProofOptionUnwrapFailed(); // 0x6ebb97ea
    /// @notice Thrown when a BN254 value is out of bounds
    error BN254ValueOutOfBounds(uint256 value); // 0x501f9998
    /// @notice Thrown when a kid decoding fails
    error KidDecodingFailed(string headerB64); // 0xa61e4ac8
    /// @notice Thrown when the JWT proof verification fails
    error JwtProofVerificationFailed(bytes reason); // 0x0dd2e62c
    /// @notice Thrown when the Poseidon proof verification fails
    error PoseidonProofVerificationFailed(bytes reason); // 0x566d8b5a
    /// @notice Thrown when a compressed public key is invalid
    error InvalidEphemeralPubkey(uint256[2] ephemeralPubkey); // 0xeac9fcc7
    /// @notice Thrown when a proof statement (h1, h2) was already accepted; prevents replay
    error ProofAlreadyUsed(bytes32 statement);
    /// @notice Thrown when issB64 does not decode to a single-claim "iss" JSON fragment
    error InvalidIssuerClaim(string issB64);
    /// @notice Thrown when indexMod4 is outside the supported range for issuer decoding
    error InvalidIssuerIndex(uint8 indexMod4);
}

/**
 * @title ZkLoginEvents
 * @notice Collection of events emitted by the ZkLogin system
 */
library ZkLoginEvents {
    /// @notice Emitted when an account is updated
    /// @param accountIdentifier The identifier of the updated account
    /// @param ephAddress The ephemeral address associated with the account
    /// @param expTimestamp The Unix timestamp when the ephemeral address expires
    event AccountUpdated(
        ZkLogin.AccountIdentifier indexed accountIdentifier, address indexed ephAddress, uint64 expTimestamp
    );
}

/**
 * @title ZkLogin
 * @notice Core library for ZkLogin functionality
 * @dev Provides data structures and functions for ZK proof-based authentication
 */
library ZkLogin {
    /// @notice Custom type for account identifiers
    type AccountIdentifier is bytes32;

    /// @notice Account data structure
    struct Account {
        AccountIdentifier accountIdentifier;
        address ephAddress;
        uint64 expTimestamp;
    }

    /// @notice Global state for ZkLogin system
    struct State {
        mapping(AccountIdentifier accountIdentifier => Account account) accounts;
        IZkLoginJwtProofVerifier jwtVerifier;
        IZkLoginPoseidonProofVerifier poseidonVerifier;
        IZkLoginJwkOracle jwkOracle;
        /// @dev keccak256(h1, h2) of every accepted statement. A statement is accepted once.
        mapping(bytes32 statement => bool used) consumedStatements;
    }

    /// @notice Signature data structure
    struct Signature {
        bytes ephemeralSignature;
        ProofOption proof;
    }

    /// @notice Poseidon proof data structure
    struct PoseidonProof {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256[2] pubSignals;
    }

    /// @notice JWT proof data structure
    struct JwtProof {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256[1] pubSignals;
    }

    /// @notice Combined proof data structure
    struct Proof {
        PoseidonProof poseidonProof;
        JwtProof jwtProof;
        ProofParams params;
    }

    /// @notice Parameters for a proof
    struct ProofParams {
        uint256[2] ephemeralPubkey;
        uint256 addressSeed;
        string issB64;
        uint8 issIndexInPayloadMod4;
        string headerB64;
        uint64 expTimestamp;
        uint256[] modulus;
        JwtHeaderKidHint headerKidHint;
    }

    /// @notice Optional proof container
    struct ProofOption {
        bytes optionalEncodedProof;
    }

    /**
     * @notice Hint for decoding a kid from a header
     */
    struct JwtHeaderKidHint {
        string beforeKid;
        string kid;
        string afterKid;
    }

    /**
     * @notice Initializes the ZkLogin state
     * @param self The ZkLogin state
     * @param jwtVerifier The JWT verifier to set
     * @param poseidonVerifier The Poseidon verifier to set
     */
    function initialize(
        State storage self,
        IZkLoginJwtProofVerifier jwtVerifier,
        IZkLoginPoseidonProofVerifier poseidonVerifier,
        IZkLoginJwkOracle jwkOracle
    ) internal {
        self.jwtVerifier = jwtVerifier;
        self.poseidonVerifier = poseidonVerifier;
        self.jwkOracle = jwkOracle;
    }

    /**
     * @notice Update an account with a new proof
     * @param self The ZkLogin state
     * @param proof The proof to use for updating
     * @return account The updated account
     */
    function updateAccount(State storage self, Proof calldata proof) internal returns (Account memory account) {
        return ZkLoginState.updateAccount(self, proof);
    }

    /**
     * @notice Process a signature with optional proof
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @param signature The signature to process
     * @param messageHash The hash of the message that was signed
     * @return Whether the account was updated
     */
    function processSignatureCalldata(
        State storage self,
        AccountIdentifier accountIdentifier,
        Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool) {
        return ZkLoginState.processSignatureCalldata(self, accountIdentifier, signature, messageHash);
    }

    /**
     * @notice Process a signature with optional proof
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @param signature The signature to process
     * @param messageHash The hash of the message that was signed
     * @return Whether the account was updated
     */
    function processSignatureCalldataBytes(
        State storage self,
        AccountIdentifier accountIdentifier,
        bytes calldata signature,
        bytes32 messageHash
    ) internal returns (bool) {
        Signature calldata sig;
        assembly {
            sig := signature.offset
        }

        return ZkLoginState.processSignatureCalldata(self, accountIdentifier, sig, messageHash);
    }

    /**
     * @notice Read-only signature check for ERC-4337 validation
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @param signature The encoded signature
     * @param messageHash The signed hash
     * @return expTimestamp The session expiry
     */
    function authorizeSignature(
        State storage self,
        AccountIdentifier accountIdentifier,
        bytes calldata signature,
        bytes32 messageHash
    ) internal view returns (uint64 expTimestamp) {
        return ZkLoginState.authorizeSignature(self, accountIdentifier, signature, messageHash);
    }

    /**
     * @notice Gets an account from the state
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @return The account
     */
    function getAccount(State storage self, AccountIdentifier accountIdentifier)
        internal
        view
        returns (Account storage)
    {
        return self.accounts[accountIdentifier];
    }

    /**
     * @notice Gets the current ephemeral address for an account
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @return addr The ephemeral address
     * @return ok Whether the address is valid
     */
    function getEphAddress(State storage self, AccountIdentifier accountIdentifier)
        internal
        view
        returns (address addr, bool ok)
    {
        Account memory account = self.accounts[accountIdentifier];
        return (account.ephAddress, account.ephAddress != address(0) && account.expTimestamp >= block.timestamp);
    }

    /**
     * @notice Gets the JWT verifier
     * @param self The ZkLogin state
     * @return The JWT verifier
     */
    function getJwtVerifier(State storage self) internal view returns (IZkLoginJwtProofVerifier) {
        return self.jwtVerifier;
    }

    /**
     * @notice Sets the JWT verifier
     * @param self The ZkLogin state
     * @param jwtVerifier The JWT verifier to set
     */
    function setJwtVerifier(State storage self, IZkLoginJwtProofVerifier jwtVerifier) internal {
        self.jwtVerifier = jwtVerifier;
    }

    /**
     * @notice Gets the Poseidon verifier
     * @param self The ZkLogin state
     * @return The Poseidon verifier
     */
    function getPoseidonVerifier(State storage self) internal view returns (IZkLoginPoseidonProofVerifier) {
        return self.poseidonVerifier;
    }

    /**
     * @notice Sets the Poseidon verifier
     * @param self The ZkLogin state
     * @param poseidonVerifier The Poseidon verifier to set
     */
    function setPoseidonVerifier(State storage self, IZkLoginPoseidonProofVerifier poseidonVerifier) internal {
        self.poseidonVerifier = poseidonVerifier;
    }

    /**
     * @notice Gets the JWK oracle
     * @param self The ZkLogin state
     * @return The JWK oracle
     */
    function getJwkOracle(State storage self) internal view returns (IZkLoginJwkOracle) {
        return self.jwkOracle;
    }

    /**
     * @notice Sets the JWK oracle
     * @param self The ZkLogin state
     * @param jwkOracle The JWK oracle to set
     */
    function setJwkOracle(State storage self, IZkLoginJwkOracle jwkOracle) internal {
        self.jwkOracle = jwkOracle;
    }
}

/**
 * @title ZkLoginProofOption
 * @notice Library for handling optional proofs
 * @dev Implements Option pattern for ZkLogin proofs
 */
library ZkLoginProofOption {
    /**
     * @notice Check if a proof option contains a proof
     * @param option The proof option to check
     * @return True if the option contains a proof
     */
    function isSomeCalldata(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length > 0;
    }

    /**
     * @notice Check if a proof option is empty
     * @param option The proof option to check
     * @return True if the option is empty
     */
    function isNoneCalldata(ZkLogin.ProofOption calldata option) internal pure returns (bool) {
        return option.optionalEncodedProof.length == 0;
    }

    /**
     * @notice Unwrap a proof option to get the proof
     * @param option The proof option to unwrap
     * @return proof The unwrapped proof
     * @dev Reverts if the option is empty
     */
    function unwrapCalldata(ZkLogin.ProofOption calldata option) internal pure returns (ZkLogin.Proof calldata proof) {
        if (isNoneCalldata(option)) {
            revert ZkLoginErrors.ProofOptionUnwrapFailed();
        }

        return _decodeProofCalldata(option.optionalEncodedProof);
    }

    /// @notice Helper struct for decoding proofs
    /// @dev This allows the caller to encode the proof directly using
    /// abi.encode or the equivalent in e.g. their external library without
    /// having to worry about removing the prefix. This does mean we have
    /// some 'unused' calldata bytes though. So a small sacrifice for caller
    /// convenience.
    struct ZkLoginProofTuple {
        ZkLogin.Proof proof;
    }

    /**
     * @notice Decode a proof from bytes
     * @param data The encoded proof data
     * @return proof The decoded proof
     * @dev Uses assembly to efficiently decode the proof
     */
    function _decodeProofCalldata(bytes calldata data) private pure returns (ZkLogin.Proof calldata proof) {
        ZkLoginProofTuple calldata proofTuple;
        assembly {
            proofTuple := data.offset
        }
        return proofTuple.proof;
    }
}

/**
 * @title ZkLoginState
 * @notice Library for managing ZkLogin state
 * @dev Handles account updates and signature verification
 */
library ZkLoginState {
    using ZkLoginProof for ZkLogin.Proof;
    using ZkLoginProofOption for ZkLogin.ProofOption;
    using ZkLoginAccount for ZkLogin.Account;

    /**
     * @notice Update an account with a new proof
     * @param self The ZkLogin state
     * @param proof The proof to use for updating
     * @return account The updated account
     */
    function updateAccount(ZkLogin.State storage self, ZkLogin.Proof calldata proof)
        internal
        returns (ZkLogin.Account memory account)
    {
        proof.validateCalldata();
        proof.verifyCalldata(self.jwtVerifier, self.poseidonVerifier, self.jwkOracle);

        // Each statement (h1, h2) installs at most one session. Replaying an older proof
        // from calldata history therefore cannot overwrite a newer key.
        bytes32 statement = keccak256(abi.encode(proof.poseidonProof.pubSignals));
        if (self.consumedStatements[statement]) {
            revert ZkLoginErrors.ProofAlreadyUsed(statement);
        }
        self.consumedStatements[statement] = true;

        account = ZkLoginAccount.fromProofCalldata(proof);
        if (account.expTimestamp < block.timestamp) {
            revert ZkLoginErrors.ExpiredEphAddress(account.expTimestamp, uint64(block.timestamp));
        }

        self.accounts[account.accountIdentifier] = account;

        emit ZkLoginEvents.AccountUpdated(account.accountIdentifier, account.ephAddress, account.expTimestamp);
    }

    /**
     * @notice Checks an ephemeral signature without writing state. Used by ERC-4337
     *         validation, which must not modify storage or verify proofs.
     * @dev Rejects signatures that carry an embedded proof.
     * @return expTimestamp The session expiry for the EntryPoint validUntil field.
     */
    function authorizeSignature(
        ZkLogin.State storage self,
        ZkLogin.AccountIdentifier accountIdentifier,
        bytes calldata signature,
        bytes32 messageHash
    ) internal view returns (uint64 expTimestamp) {
        ZkLogin.Account memory account = self.accounts[accountIdentifier];
        if (account.ephAddress == address(0)) {
            revert ZkLoginErrors.InvalidEphemeralSignature();
        }

        ZkLogin.Signature calldata sig;
        assembly {
            sig := signature.offset
        }
        if (sig.proof.optionalEncodedProof.length != 0) {
            revert ZkLoginErrors.InvalidEphemeralSignature();
        }

        account.verifySignatureCalldata(sig, messageHash);
        return account.expTimestamp;
    }


    /**
     * @notice Process a signature with optional proof
     * @param self The ZkLogin state
     * @param accountIdentifier The identifier of the account
     * @param signature The signature to process
     * @param messageHash The hash of the message that was signed
     * @return updated Whether the account was updated
     */
    function processSignatureCalldata(
        ZkLogin.State storage self,
        ZkLogin.AccountIdentifier accountIdentifier,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) internal returns (bool updated) {
        ZkLogin.Account memory account = self.accounts[accountIdentifier];

        (ZkLogin.Account memory newAccount, bool exists) = tryProcessProofCalldata(self, signature.proof);
        if (exists) {
            if (
                ZkLogin.AccountIdentifier.unwrap(newAccount.accountIdentifier)
                    != ZkLogin.AccountIdentifier.unwrap(accountIdentifier)
            ) {
                revert ZkLoginErrors.InvalidAccountIdentifier(newAccount.accountIdentifier, accountIdentifier);
            }

            account = newAccount;
            updated = true;
        }

        account.verifySignatureCalldata(signature, messageHash);
    }

    /**
     * @notice Try to process a proof option
     * @param self The ZkLogin state
     * @param proof The proof option to process
     * @return newAccount The updated account if the proof was processed
     * @return exists Whether the proof was processed
     */
    function tryProcessProofCalldata(ZkLogin.State storage self, ZkLogin.ProofOption calldata proof)
        internal
        returns (ZkLogin.Account memory newAccount, bool exists)
    {
        exists = proof.isSomeCalldata();

        if (exists) {
            newAccount = updateAccount(self, proof.unwrapCalldata());
        }
    }
}

/**
 * @title ZkLoginProof
 * @notice Library for handling ZkLogin proofs
 * @dev Provides validation and verification functions for proofs
 */
library ZkLoginProof {
    using ZkLoginProofParams for ZkLogin.ProofParams;
    using ZkLoginHashing for ZkLoginHashing.Hasher;

    /**
     * @notice Validate a proof
     * @param proof The proof to validate
     * @dev Checks that the proof parameters are valid and that the public signals match
     */
    function validateCalldata(ZkLogin.Proof calldata proof) internal view {
        proof.params.validateCalldata();

        // Ensure the zkLogin poseidon hashes match
        if (proof.jwtProof.pubSignals[0] != proof.poseidonProof.pubSignals[0]) {
            revert ZkLoginErrors.InvalidPoseidonProofZkLoginHash(
                proof.jwtProof.pubSignals[0], proof.poseidonProof.pubSignals[0]
            );
        }

        // Ensure the simple poseidon hash matches
        uint256 simpleProofHash = _simplePoseidonHash(proof);
        if (simpleProofHash != proof.poseidonProof.pubSignals[1]) {
            revert ZkLoginErrors.InvalidPoseidonProofSimpleHash(simpleProofHash, proof.poseidonProof.pubSignals[1]);
        }
    }

    /**
     * @notice Verify a proof using the verifiers
     * @param proof The proof to verify
     * @param jwtVerifier The JWT verifier to use
     * @param poseidonVerifier The Poseidon verifier to use
     */
    function verifyCalldata(
        ZkLogin.Proof calldata proof,
        IZkLoginJwtProofVerifier jwtVerifier,
        IZkLoginPoseidonProofVerifier poseidonVerifier,
        IZkLoginJwkOracle jwkOracle
    ) internal view {
        proof.params.verifyCalldata(jwkOracle);

        if (!_verifyPoseidonProof(proof.poseidonProof, poseidonVerifier)) {
            revert ZkLoginErrors.InvalidPoseidonProof();
        }
        if (!_verifyJwtProof(proof.jwtProof, jwtVerifier)) {
            revert ZkLoginErrors.InvalidJwtProof();
        }
    }

    /**
     * @notice Parse a proof from calldata
     * @param data The calldata to parse
     * @return proof The parsed proof
     */
    function parseCalldata(bytes calldata data) internal pure returns (ZkLogin.Proof calldata proof) {
        assembly {
            proof := data.offset
        }
    }

    /**
     * @notice Hash a proof
     * @param proof The proof to hash
     * @return The hash of the proof
     */
    function _simplePoseidonHash(ZkLogin.Proof calldata proof) private pure returns (uint256) {
        ZkLoginHashing.Hasher memory hasher;

        hasher.update(proof.params.ephemeralPubkey[0]);
        hasher.update(proof.params.ephemeralPubkey[1]);
        hasher.update(proof.params.addressSeed);
        hasher.update(proof.params.expTimestamp);
        hasher.update(
            ZkLoginPacking.packBytes(bytes(_padString(proof.params.issB64, ZkLoginProofParams.MAX_ISSUER_B64_LENGTH)))
        );
        hasher.update(proof.params.issIndexInPayloadMod4);
        hasher.update(
            ZkLoginPacking.packBytes(
                bytes(_padString(proof.params.headerB64, ZkLoginProofParams.MAX_HEADER_B64_LENGTH))
            )
        );
        hasher.update(proof.params.modulus);

        return hasher.finalize();
    }

    /**
     * @notice Verify a JWT proof
     * @param proof The proof to verify
     * @param jwtVerifier The JWT verifier to use
     * @return True if the proof is valid
     */
    function _verifyJwtProof(ZkLogin.JwtProof calldata proof, IZkLoginJwtProofVerifier jwtVerifier)
        internal
        view
        returns (bool)
    {
        try jwtVerifier.verifyProof(proof.a, proof.b, proof.c, proof.pubSignals) returns (bool success) {
            return success;
        } catch (bytes memory reason) {
            revert ZkLoginErrors.JwtProofVerificationFailed(reason);
        }
    }

    /**
     * @notice Verify a Poseidon proof
     * @param proof The proof to verify
     * @param poseidonVerifier The Poseidon verifier to use
     * @return True if the proof is valid
     */
    function _verifyPoseidonProof(ZkLogin.PoseidonProof calldata proof, IZkLoginPoseidonProofVerifier poseidonVerifier)
        internal
        view
        returns (bool)
    {
        try poseidonVerifier.verifyProof(proof.a, proof.b, proof.c, proof.pubSignals) returns (bool success) {
            return success;
        } catch (bytes memory reason) {
            revert ZkLoginErrors.PoseidonProofVerificationFailed(reason);
        }
    }

    /**
     * @notice Pad a string to a specific length
     * @dev This assumes a clean memory after the free memory pointer.
     * @param str The string to pad
     * @return The padded string
     */
    function _padString(string memory str, uint256 length) internal pure returns (string memory) {
        if (bytes(str).length >= length) {
            return str;
        }

        string memory destStr = new string(length);

        assembly {
            let strLen := mload(str)
            let padLen := sub(length, strLen)

            let srcPtr := add(str, 0x20)
            let destPtr := add(destStr, 0x20)

            // Copy full words plus 1 if there are remaining bytes
            // Rest of the allocated range is considered zero-ed already
            let srcEndPtr := add(srcPtr, mul(add(div(strLen, 0x20), gt(mod(strLen, 0x20), 0)), 0x20))
            for {} lt(srcPtr, srcEndPtr) {
                srcPtr := add(srcPtr, 0x20)
                destPtr := add(destPtr, 0x20)
            } { mstore(destPtr, mload(srcPtr)) }
        }

        return destStr;
    }
}

/**
 * @title ZkLoginProofParams
 * @notice Library for handling ZkLogin proof parameters
 * @dev Provides validation functions for proof parameters
 */
library ZkLoginProofParams {
    uint256 constant MAX_ISSUER_B64_LENGTH = 224;
    uint256 constant MAX_HEADER_B64_LENGTH = 248;

    /**
     * @notice Validate proof parameters
     * @param _params The parameters to validate
     * @dev Checks that all parameters are valid
     */
    function validateCalldata(ZkLogin.ProofParams calldata _params) internal view {
        ZkLogin.ProofParams memory params = _params;

        if (params.addressSeed == 0) {
            revert ZkLoginErrors.InvalidProofParamsAddressSeed(params.addressSeed);
        }
        // addressSeed enters Poseidon and AccountID as an integer, so it must be a canonical field element.
        ZkLoginBN254.assertBounds(params.addressSeed);

        if (bytes(params.issB64).length > MAX_ISSUER_B64_LENGTH) {
            revert ZkLoginErrors.InvalidProofParamsIssB64(params.issB64);
        }

        if (params.issIndexInPayloadMod4 >= 4) {
            revert ZkLoginErrors.InvalidProofParamsIssIndexInPayloadMod4(params.issIndexInPayloadMod4);
        }

        if (bytes(params.headerB64).length > MAX_HEADER_B64_LENGTH) {
            revert ZkLoginErrors.InvalidProofParamsHeaderB64(params.headerB64);
        }

        // TODO: Check if maybe we can do a larger pack here. For now keeping it at 128 bit chunks
        if (params.modulus.length != 16) {
            revert ZkLoginErrors.InvalidProofParamsModulusLength(params.modulus.length);
        }

        // This step is necessary to ensure sanity when hashing these values later
        for (uint256 i = 0; i < params.modulus.length; i++) {
            if (params.modulus[i] > type(uint128).max) {
                revert ZkLoginErrors.InvalidProofParamsModulusValue(i, params.modulus[i]);
            }
        }
    }

    /**
     * @notice Verify proof parameters
     * @param params The parameters to verify
     * @param jwkOracle The JWK oracle to use
     * @dev Checks that all parameters are valid
     */
    function verifyCalldata(ZkLogin.ProofParams calldata params, IZkLoginJwkOracle jwkOracle) internal view {
        string memory iss = ZkLoginIssuer.canonical(params.issB64, params.issIndexInPayloadMod4);
        (uint256[] memory modulus, bool found) = jwkOracle.getModulus(iss, _getKid(params));
        if (!found) {
            revert ZkLoginErrors.UnknownProvider(iss, _getKid(params));
        }

        if (modulus.length != params.modulus.length) {
            revert ZkLoginErrors.InvalidProofParamsModulusMismatch();
        }

        for (uint256 i = 0; i < modulus.length; i++) {
            if (modulus[i] != params.modulus[i]) {
                revert ZkLoginErrors.InvalidProofParamsModulusMismatch();
            }
        }
    }

    /**
     * @notice Get the kid from the proof parameters
     * @param params The parameters to get the kid from
     * @return The kid
     */
    function _getKid(ZkLogin.ProofParams calldata params) internal pure returns (string memory) {
        (string memory kid, bool ok) = ZkLoginHeaderDecoding.getKid(params.headerB64, params.headerKidHint);

        if (!ok) {
            revert ZkLoginErrors.KidDecodingFailed(params.headerB64);
        }

        return kid;
    }
}

/**
 * @title ZkLoginAccount
 * @notice Library for handling ZkLogin accounts
 * @dev Provides functions for creating and verifying accounts
 */
library ZkLoginAccount {
    using ZkLoginSecp256k1 for ZkLoginSecp256k1.Pubkey;

    /**
     * @notice Create an account from a proof
     * @param proof The proof to use
     * @return account The created account
     */
    function fromProofCalldata(ZkLogin.Proof calldata proof) internal pure returns (ZkLogin.Account memory account) {
        account.ephAddress = _addressFromProofParams(proof.params);
        account.expTimestamp = proof.params.expTimestamp;
        account.accountIdentifier = _accountIdentifierFromProofParams(proof.params);
    }

    /**
     * @notice Create an account identifier from proof parameters
     * @param params The proof parameters
     * @return The account identifier
     */
    function _accountIdentifierFromProofParams(ZkLogin.ProofParams calldata params)
        private
        pure
        returns (ZkLogin.AccountIdentifier)
    {
        string memory iss = ZkLoginIssuer.canonical(params.issB64, params.issIndexInPayloadMod4);
        return ZkLogin.AccountIdentifier.wrap(keccak256(abi.encode(params.addressSeed, iss)));
    }

    /**
     * @notice Create an address from proof parameters
     * @param params The proof parameters
     * @return The address
     */
    function _addressFromProofParams(ZkLogin.ProofParams calldata params) private pure returns (address) {
        (ZkLoginSecp256k1.Pubkey memory pubkey, bool ok) =
            ZkLoginSecp256k1.pubkeyFromCircuitDataCalldata(params.ephemeralPubkey);
        if (!ok) {
            revert ZkLoginErrors.InvalidProofParamsEphemeralPubkey(params.ephemeralPubkey);
        }

        return ZkLoginSecp256k1.addressFromPubkey(pubkey);
    }

    /**
     * @notice Verify a signature against an account
     * @param account The account to verify against
     * @param signature The signature to verify
     * @param messageHash The hash of the message that was signed
     * @dev Checks the ephemeral signature. Expiry is enforced by the EntryPoint
     *      through the validUntil value returned by validateUserOp.
     */
    function verifySignatureCalldata(
        ZkLogin.Account memory account,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) internal view {
        address signer = ECDSA.tryRecover(messageHash, signature.ephemeralSignature);
        if (signer == account.ephAddress) {
            return;
        }

        bytes32 ethHash = ECDSA.toEthSignedMessageHash(messageHash);
        signer = ECDSA.tryRecover(ethHash, signature.ephemeralSignature);
        if (signer == address(0)) {
            revert ZkLoginErrors.InvalidEphemeralSignature();
        }
        if (signer != account.ephAddress) {
            revert ZkLoginErrors.InvalidEphemeralSignatureSigner(account.ephAddress, signer);
        }
    }
}

/**
 * @title ZkLoginSecp256k1
 * @notice Library for ECDSA operations in ZkLogin
 * @dev Provides functions for handling public keys.
 *
 * As seen in https://github.com/MystenLabs/ts-sdks/blob/eb91fbaae38f65f8bf7249b778a3c733edf8e612/packages/typescript/src/zklogin/nonce.ts#L27
 * zkLogin uses two field elements to hold a public key that we can define
 * as [upper, lower]. They are defined as follows:
 * upper = pubkeyBE / 2^128
 * lower = pubkeyBE % 2^128
 *
 * The pubkeyBE is the big-endian encoding of the public key following Sui's
 * format, which embeds a prefix byte to indicate the key type. In the case of
 * secp256k1, this prefix is 0x01, and the public key itself is the compressed
 * version, which is parityPrefix || x-coordinate. parityPrefix is 0x02 if the
 * y-coordinate is even, and 0x03 if it's odd.
 *
 * So, in the end, we have that
 * pubkeyBE = 0x01 || parityPrefix || x-coordinate.
 *
 * This means that upper = 0x01 || parityPrefix || x-coordinate[31:16], and
 * lower = x-coordinate[15:0].
 *
 * This means that to reconstruct the compressed public key, which we can
 * define as { uint8 prefix, uint256 compressedPubkey }, we can do the
 * following:
 *
 * prefix = uint8(upperBytes[14]);
 * compressedPubkey = ((upper << 128) | lower);
 *
 * Provided that we validate the prefix and the bounds of the upper and lower
 * field elements.
 */
library ZkLoginSecp256k1 {
    uint256 constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    uint256 constant UPPER_LIMIT = type(uint144).max;
    uint256 constant LOWER_LIMIT = type(uint128).max;
    bytes1 constant UPPER_SUI_PREFIX_BYTE_SECP256K1 = 0x01;
    uint256 constant UPPER_SUI_PREFIX_BYTE_IDX = 14;
    uint256 constant UPPER_PREFIX_BYTE_IDX = 15;
    uint256 constant PREFIX_Y_EVEN = 0x02;
    uint256 constant PREFIX_Y_ODD = 0x03;

    /// @notice Public key structure
    struct Pubkey {
        uint256 x;
        uint256 y;
    }

    /**
     * @notice Decode a compressed public key from circuit data
     * @param data The circuit data
     * @return prefix The prefix of the compressed public key
     * @return compressedPubkey The compressed public key
     * @return ok Whether the decompression was successful
     */
    function _compressedPubkeyFromCircuitData(uint256[2] calldata data)
        private
        pure
        returns (uint8 prefix, uint256 compressedPubkey, bool ok)
    {
        uint256 upper = data[0];
        uint256 lower = data[1];

        prefix = uint8(bytes32(upper)[UPPER_PREFIX_BYTE_IDX]);

        if (
            (upper > UPPER_LIMIT || lower > LOWER_LIMIT)
                || bytes32(upper)[UPPER_SUI_PREFIX_BYTE_IDX] != UPPER_SUI_PREFIX_BYTE_SECP256K1
                || (prefix != PREFIX_Y_EVEN && prefix != PREFIX_Y_ODD)
        ) {
            return (0, 0, false);
        }

        ok = true;
        // no need to mod lower because it's already less than 2^128
        compressedPubkey = ((upper << 128) | lower);
    }

    /**
     * @notice Modular exponentiation
     * Source: https://github.com/androlo/standard-contracts/blob/master/contracts/src/crypto/ECCMath.sol
     * @param base The base
     * @param exponent The exponent
     * @return The result of the modular exponentiation
     */
    function _modExp(uint256 base, uint256 exponent) private pure returns (uint256) {
        if (base == 0) return 0;
        if (exponent == 0) return 1;

        uint256 r = 1;
        uint256 mask = 2 ** 255;

        /// @solidity memory-safe-assembly
        assembly {
            for {} gt(mask, 0) {} {
                r := mulmod(mulmod(r, r, P), exp(base, iszero(iszero(and(exponent, mask)))), P)
                r := mulmod(mulmod(r, r, P), exp(base, iszero(iszero(and(exponent, div(mask, 2))))), P)
                r := mulmod(mulmod(r, r, P), exp(base, iszero(iszero(and(exponent, div(mask, 4))))), P)
                r := mulmod(mulmod(r, r, P), exp(base, iszero(iszero(and(exponent, div(mask, 8))))), P)
                mask := div(mask, 16)
            }
        }

        return r;
    }

    /**
     * @notice Decompress a compressed public key
     * @param compressedPubkey The compressed public key to decompress
     * @return pubkey The decompressed public key
     * @return ok Whether the decompression was successful
     */
    function _decompressPubkey(uint8 prefix, uint256 compressedPubkey)
        private
        pure
        returns (Pubkey memory pubkey, bool ok)
    {
        // Calculate x^3 + 7 mod P
        // y^2 = x^3 + 7 (mod P)
        uint256 xCubed = mulmod(compressedPubkey, compressedPubkey, P);
        xCubed = mulmod(xCubed, compressedPubkey, P);
        uint256 alpha = addmod(xCubed, 7, P);

        // Calculate the modular square root y = alpha^((P+1)/4) mod P
        // This works because P is prime and P % 4 == 3
        uint256 beta = (P + 1) / 4;
        uint256 y = _modExp(alpha, beta);

        if (mulmod(y, y, P) != alpha) {
            return (Pubkey(0, 0), false);
        }

        // Determine the parity of the calculated y
        uint256 calculatedParity = y % 2;
        // Determine the expected parity from the prefix
        uint256 expectedParity;
        if (prefix == PREFIX_Y_EVEN) {
            expectedParity = 0;
        } else if (prefix == PREFIX_Y_ODD) {
            expectedParity = 1;
        } else {
            return (Pubkey(0, 0), false);
        }

        // If the calculated parity doesn't match the expected parity, use the other root (P - y)
        if (calculatedParity != expectedParity) {
            y = P - y;
        }

        ok = true;
        pubkey.x = compressedPubkey;
        pubkey.y = y;
    }

    /**
     * @notice Create a public key from bytes
     * @param data The bytes to convert
     * @return pubkey The created public key
     * @return ok Whether the creation was successful
     */
    function pubkeyFromCircuitDataCalldata(uint256[2] calldata data)
        internal
        pure
        returns (Pubkey memory pubkey, bool ok)
    {
        (uint8 prefix, uint256 compressedPubkey, bool compressionOk) = _compressedPubkeyFromCircuitData(data);
        if (!compressionOk) {
            return (Pubkey(0, 0), false);
        }

        (pubkey, ok) = _decompressPubkey(prefix, compressedPubkey);
    }

    /**
     * @notice Check if a public key is on the curve
     * @param pubkey The public key to check
     * @return Whether the public key is on the curve
     */
    function validate(Pubkey memory pubkey) internal pure returns (bool) {
        if (pubkey.x >= P || pubkey.y >= P) {
            return false;
        }

        uint256 ySquared = mulmod(pubkey.y, pubkey.y, P);
        uint256 xCubed = mulmod(mulmod(pubkey.x, pubkey.x, P), pubkey.x, P);
        uint256 xCubedPlus7 = addmod(xCubed, 7, P);

        return ySquared == xCubedPlus7;
    }

    /**
     * @notice Computes the address from a public key
     * @param pubkey The public key to compute the address from
     * @return The address of the public key
     */
    function addressFromPubkey(Pubkey memory pubkey) internal pure returns (address) {
        bytes32 hash;

        /// @solidity memory-safe-assembly
        assembly {
            hash := keccak256(pubkey, 0x40)
        }

        return address(uint160(uint256(hash)));
    }
}

/**
 * @title ZkLoginHeaderDecoding
 * @notice Library for decoding ZkLogin headers
 */
library ZkLoginHeaderDecoding {
    /**
     * @notice Decode a header
     * @param headerB64 The header to decode
     * @param hint The hint for decoding the kid
     * @return kid The decoded kid
     * @return ok Whether the kid was decoded successfully
     */
    function getKid(string calldata headerB64, ZkLogin.JwtHeaderKidHint calldata hint)
        internal
        pure
        returns (string memory kid, bool ok)
    {
        string memory header = string(Base64.decode(headerB64));
        string memory expectedJson = string.concat(hint.beforeKid, '"kid":"', hint.kid, '"', hint.afterKid);

        bool isSameLength = bytes(header).length == bytes(expectedJson).length;
        bool isSameHash = keccak256(bytes(header)) == keccak256(bytes(expectedJson));

        ok = isSameLength && isSameHash;

        if (!ok) {
            return ("", false);
        }

        return (hint.kid, true);
    }
}

/**
 * @title ZkLoginPacking
 * @notice Library for packing and unpacking ZkLogin data
 * @dev Provides functions for packing and unpacking ZkLogin data
 */
library ZkLoginPacking {
    uint256 constant PACK_WIDTH = 248;
    uint256 constant PACK_WIDTH_BYTES = 31;

    /**
     * @notice Pack bytes into an array of PACK_WIDTH-bit integers
     * @param data The bytes to pack
     * @return packed The packed data
     */
    function packBytes(bytes memory data) internal pure returns (uint256[] memory packed) {
        uint256 length = packedLength(data.length);
        packed = new uint256[](length);

        /// @solidity memory-safe-assembly
        assembly {
            let dataPtr := add(data, 0x20)
            let packedReversePtr := add(packed, mul(length, 0x20))

            let chunkEnd := add(dataPtr, mload(data))
            let remainingBytes := mod(mload(data), PACK_WIDTH_BYTES)

            for { let i := 0 } lt(i, length) { i := add(i, 1) } {
                let chunkStart := sub(chunkEnd, PACK_WIDTH_BYTES)
                let chunk := mload(chunkStart)
                let packedValue := shr(8, chunk)

                // If the last chunk, mask out the remaining bytes
                if eq(i, sub(length, 1)) {
                    if gt(remainingBytes, 0) {
                        let mask := sub(shl(mul(8, remainingBytes), 1), 1)
                        packedValue := and(packedValue, mask)
                    }
                }

                mstore(packedReversePtr, packedValue)
                packedReversePtr := sub(packedReversePtr, 0x20)
                chunkEnd := chunkStart
            }
        }
    }

    /**
     * @notice Computes the required number of integers to pack a given number of bytes
     * @dev ceil(dataLength / PACK_WIDTH)
     * @param dataLength The number of bytes to pack
     * @return The required number of integers
     */
    function packedLength(uint256 dataLength) internal pure returns (uint256) {
        return (dataLength + PACK_WIDTH_BYTES - 1) / PACK_WIDTH_BYTES;
    }
}

library ZkLoginHashing {
    struct Hasher {
        uint256 digest;
    }

    /**
     * @notice Updates the cumulative hash with a new value
     * @param self The hasher
     * @param value The new value to update with
     */
    function update(Hasher memory self, uint256 value) internal pure {
        ZkLoginBN254.assertBounds(value);

        self.digest = _poseidonT3(self.digest, value);
    }

    /**
     * @notice Updates the cumulative hash with multiple values
     * @param self The hasher
     * @param values The values to update with
     */
    function update(Hasher memory self, uint256[] memory values) internal pure {
        for (uint256 i = 0; i < values.length; i++) {
            update(self, values[i]);
        }
    }

    /**
     * @notice Finalizes the hash
     * @param self The hasher
     * @return The final hash
     */
    function finalize(Hasher memory self) internal pure returns (uint256) {
        return self.digest;
    }

    /**
     * @notice Hashes two values using the Poseidon hash function
     * @param a The first value
     * @param b The second value
     * @return The hash of the two values
     */
    function _poseidonT3(uint256 a, uint256 b) private pure returns (uint256) {
        return PoseidonT3.hash([a, b]);
    }
}

/**
 * @title ZkLoginBN254
 * @notice Library for BN254 utilities in ZkLogin
 */
library ZkLoginBN254 {
    /// @dev BN254 scalar field order r (the field of the Poseidon inputs and Groth16 signals).
    uint256 constant BN254_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    function assertBounds(uint256 value) internal pure {
        if (value >= BN254_SCALAR_FIELD) {
            revert ZkLoginErrors.BN254ValueOutOfBounds(value);
        }
    }
}

/**
 * @title ZkLoginAccountIdentifier
 * @notice Library for handling ZkLogin account identifiers
 */
library ZkLoginAccountIdentifier {
    ZkLogin.AccountIdentifier internal constant ZERO = ZkLogin.AccountIdentifier.wrap(bytes32(0));

    /**
     * @notice Checks if an account identifier is zero
     * @param accountIdentifier The account identifier to check
     * @return Whether the account identifier is zero
     */
    function isZero(ZkLogin.AccountIdentifier accountIdentifier) internal pure returns (bool) {
        return ZkLogin.AccountIdentifier.unwrap(accountIdentifier) == bytes32(0);
    }
}

/**
 * @title ZkLoginIssuer
 * @notice Recovers the canonical issuer string from the Base64URL window carried in a proof.
 * @dev Mirrors the decoding of @mysten/sui extractClaimValue: indexMod4 gives the number of
 *      leading bits to drop and the final character offset gives the trailing bits to drop.
 *      The decoded fragment must be exactly one "iss" claim. Keying AccountID and the JWK
 *      oracle on this value makes both independent of the byte offset of the claim.
 */
library ZkLoginIssuer {
    function canonical(string memory issB64, uint8 indexMod4) internal pure returns (string memory) {
        if (indexMod4 > 2) revert ZkLoginErrors.InvalidIssuerIndex(indexMod4);

        bytes memory s = bytes(issB64);
        uint256 n = s.length;
        if (n < 2) revert ZkLoginErrors.InvalidIssuerClaim(issB64);

        uint256 lastOffset = (uint256(indexMod4) + n - 1) % 4;
        if (lastOffset == 0) revert ZkLoginErrors.InvalidIssuerClaim(issB64);

        uint256 startBit = 2 * uint256(indexMod4);
        uint256 endBit = n * 6 - 2 * (3 - lastOffset);
        bytes memory raw = _decodeIssuer(s, startBit, endBit, issB64);
        return _issuerValue(raw, issB64);
    }

    function _decodeIssuer(bytes memory s, uint256 startBit, uint256 endBit, string memory issB64)
        private
        pure
        returns (bytes memory raw)
    {
        if (endBit <= startBit) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
        uint256 usableBits = endBit - startBit;
        if (usableBits % 8 != 0) revert ZkLoginErrors.InvalidIssuerClaim(issB64);

        raw = new bytes(usableBits / 8);
        uint256 firstK = startBit / 6;
        uint256 lastK = (endBit - 1) / 6;
        uint256 acc;
        uint256 accBits;
        uint256 outPos;
        uint256 target = raw.length;

        for (uint256 k = firstK; k <= lastK; k++) {
            uint256 sextet = _sextet(s[k]);
            if (sextet > 63) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
            acc = (acc << 6) | sextet;
            accBits += 6;

            if (k == firstK && startBit % 6 != 0) {
                accBits -= startBit % 6;
                acc = acc & ((uint256(1) << accBits) - 1);
            }

            while (accBits >= 8 && outPos < target) {
                accBits -= 8;
                raw[outPos] = bytes1(uint8(acc >> accBits));
                acc = acc & ((uint256(1) << accBits) - 1);
                outPos++;
            }
        }
        if (outPos != target) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
    }

    /// @dev Expects exactly `"iss":"<value>"` followed by one delimiter, `,` or `}`.
    function _issuerValue(bytes memory raw, string memory issB64) private pure returns (string memory) {
        bytes memory key = bytes('"iss":"');
        if (raw.length < key.length + 2) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
        for (uint256 i = 0; i < key.length; i++) {
            if (raw[i] != key[i]) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
        }

        uint256 start = key.length;
        uint256 end = start;
        while (end < raw.length && raw[end] != '"') {
            // Escapes and control bytes are not canonical in a claim value.
            if (raw[end] == "\\" || uint8(raw[end]) < 0x20) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
            end++;
        }
        if (end == start || end + 2 != raw.length) revert ZkLoginErrors.InvalidIssuerClaim(issB64);
        if (raw[end + 1] != "," && raw[end + 1] != "}") revert ZkLoginErrors.InvalidIssuerClaim(issB64);

        bytes memory value = new bytes(end - start);
        for (uint256 i = 0; i < value.length; i++) {
            value[i] = raw[start + i];
        }
        return string(value);
    }

    function _sextet(bytes1 c) private pure returns (uint256) {
        uint8 b = uint8(c);
        if (b >= 0x41 && b <= 0x5A) return b - 0x41; // A-Z
        if (b >= 0x61 && b <= 0x7A) return b - 0x61 + 26; // a-z
        if (b >= 0x30 && b <= 0x39) return b - 0x30 + 52; // 0-9
        if (b == 0x2D) return 62; // -
        if (b == 0x5F) return 63; // _
        return 64; // invalid, rejected by the caller
    }
}

/**
 * @title IZkLoginJwtProofVerifier
 * @notice Interface for JWT proof verifiers
 */
interface IZkLoginJwtProofVerifier {
    /**
     * @notice Verifies a JWT proof
     * @param a The first part of the proof
     * @param b The second part of the proof
     * @param c The third part of the proof
     * @param input The public inputs to the proof
     * @return r Whether the proof is valid
     */
    function verifyProof(uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c, uint256[1] memory input)
        external
        view
        returns (bool r);
}

/**
 * @title IZkLoginPoseidonProofVerifier
 * @notice Interface for Poseidon proof verifiers
 */
interface IZkLoginPoseidonProofVerifier {
    /**
     * @notice Verifies a Poseidon proof
     * @param a The first part of the proof
     * @param b The second part of the proof
     * @param c The third part of the proof
     * @param input The public inputs to the proof
     * @return r Whether the proof is valid
     */
    function verifyProof(uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c, uint256[2] memory input)
        external
        view
        returns (bool r);
}

/**
 * @title IZkLoginJwkOracle
 * @notice Interface for JWK oracles
 */
interface IZkLoginJwkOracle {
    /**
     * @notice Gets the JWK modulus for a provider
     * @param issB64 The issuer base64 string
     * @param kid The key ID
     * @return modulus The JWK `n` field encoded as a sequence of 128-bit integers
     * @return found Whether the JWK was found
     */
    function getModulus(string memory issB64, string memory kid)
        external
        view
        returns (uint256[] calldata modulus, bool found);
}

/**
 * @title IZkLoginRegistry
 * @notice Interface for ZkLogin registry
 */
interface IZkLoginRegistry {
    /**
     * @notice Updates an account
     * @param proof The proof of the account
     */
    function updateAccount(ZkLogin.Proof calldata proof) external returns (ZkLogin.Account memory account);

    /**
     * @notice Processes a signature calldata
     * @param accountIdentifier The account identifier
     * @param signature The signature
     * @param messageHash The message hash
     * @return ok Whether the account was updated or not
     */
    function processSignatureCalldata(
        ZkLogin.AccountIdentifier accountIdentifier,
        ZkLogin.Signature calldata signature,
        bytes32 messageHash
    ) external returns (bool);

    /**
     * @notice Checks an ephemeral signature without writing state
     * @param accountIdentifier The identifier of the account
     * @param messageHash The hash of the message that was signed
     * @return expTimestamp The session expiry
     */
    function authorizeSignature(ZkLogin.AccountIdentifier accountIdentifier, bytes calldata signature, bytes32 messageHash)
        external
        view
        returns (uint64 expTimestamp);

    /**
     * @notice Processes a signature calldata
     * @param accountIdentifier The account identifier
     * @param signature The signature
     * @param messageHash The message hash
     * @return ok Whether the account was updated or not
     */
    function processSignatureCalldataBytes(
        ZkLogin.AccountIdentifier accountIdentifier,
        bytes calldata signature,
        bytes32 messageHash
    ) external returns (bool);

    /**
     * @notice Gets an account
     * @param accountIdentifier The account identifier
     * @return account The account
     */
    function getAccount(ZkLogin.AccountIdentifier accountIdentifier) external view returns (ZkLogin.Account memory);

    /**
     * @notice Gets the current ephemeral address for an account
     * @param accountIdentifier The account identifier
     * @return addr The ephemeral address
     * @return ok Whether the address is valid
     */
    function getEphAddress(ZkLogin.AccountIdentifier accountIdentifier) external view returns (address addr, bool ok);

    /**
     * @notice Gets the JWT verifier
     * @return jwtVerifier The JWT verifier
     */
    function getJwtVerifier() external view returns (IZkLoginJwtProofVerifier);

    /**
     * @notice Gets the Poseidon verifier
     * @return poseidonVerifier The Poseidon verifier
     */
    function getPoseidonVerifier() external view returns (IZkLoginPoseidonProofVerifier);

    /**
     * @notice Gets the JWK oracle
     * @return jwkOracle The JWK oracle
     */
    function getJwkOracle() external view returns (IZkLoginJwkOracle);
}

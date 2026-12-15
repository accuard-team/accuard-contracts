// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ISignatureVerifier} from "../interfaces/ISignatureVerifier.sol";

/// @title ECDSAVerifier
/// @notice Scheme 1: ECDSA over secp256k1, the classical half of a Accuard co-signature.
/// @dev publicKey is abi.encode(address signer) (32 bytes). signature is 65 bytes (r, s, v).
///      OpenZeppelin's ECDSA rejects high-s (malleable) signatures and the zero address.
contract ECDSAVerifier is ISignatureVerifier {
    uint16 public constant SCHEME_ID = 1;

    function schemeId() external pure returns (uint16) {
        return SCHEME_ID;
    }

    function verify(bytes32 digest, bytes calldata publicKey, bytes calldata signature) external pure returns (bool) {
        if (publicKey.length != 32 || signature.length != 65) return false;
        // forge-lint: disable-next-line(unsafe-typecast)
        uint256 word = uint256(bytes32(publicKey)); // safe: publicKey is exactly 32 bytes
        if (word >> 160 != 0) return false;
        // forge-lint: disable-next-line(unsafe-typecast)
        address signer = address(uint160(word)); // safe: upper 96 bits checked zero
        if (signer == address(0)) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(digest, signature);
        return err == ECDSA.RecoverError.NoError && recovered == signer;
    }
}

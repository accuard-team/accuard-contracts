// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

/// @title ISignatureVerifier
/// @notice One signature scheme behind one interface, so schemes can be swapped without changing the
///         contracts that ask for a signature (crypto agility).
/// @dev Scheme IDs used by Drawlet:
///        1 = ECDSA over secp256k1 (implemented: ECDSAVerifier)
///        2 = ML-DSA-44 (FIPS 204), 3 = ML-DSA-65, 4 = Falcon-512 / FN-DSA (reserved: no on-chain
///            verifier is shipped in v0.1; tests use a mock behind this interface)
///      Implementations MUST be stateless view functions and MUST return false (not revert) for a
///      signature that does not verify. A revert is treated as a failure by callers.
interface ISignatureVerifier {
    /// @return The scheme ID this verifier implements. Callers store it and compare it with the
    ///         scheme ID carried in each signature envelope.
    function schemeId() external view returns (uint16);

    /// @param digest The 32-byte message that was signed (an EIP-712 digest).
    /// @param publicKey The signer's public key in the scheme's own encoding.
    /// @param signature The signature in the scheme's own encoding.
    /// @return True only if `signature` is a valid signature of `digest` under `publicKey`.
    function verify(bytes32 digest, bytes calldata publicKey, bytes calldata signature) external view returns (bool);
}

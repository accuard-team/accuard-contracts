// SPDX-License-Identifier: UNLICENSED
// Compiles Uniswap's Permit2 (pinned to solc 0.8.17) so tests can deploy the real contract with
// deployCode("Permit2.sol:Permit2").
pragma solidity 0.8.17;

import {Permit2} from "permit2/src/Permit2.sol";

/// @dev Gives this file a contract of its own, so tooling that reads its AST has something to read.
contract Permit2Artifact {
    function permit2CreationCode() external pure returns (bytes memory) {
        return type(Permit2).creationCode;
    }
}

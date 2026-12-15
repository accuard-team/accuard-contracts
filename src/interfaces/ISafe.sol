// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

/// @notice The part of a Safe (v1.5.0) that the module uses.
interface ISafe {
    /// @dev operation: 0 = Call, 1 = DelegateCall. DrawletModule only ever passes 0.
    function execTransactionFromModuleReturnData(address to, uint256 value, bytes calldata data, uint8 operation)
        external
        returns (bool success, bytes memory returnData);

    function isModuleEnabled(address module) external view returns (bool);
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

/// @notice Read side of LockdownRegistry, used by the ERC-7710 caveat enforcers.
interface ILockdownRegistry {
    /// @return The delegator's lockdown level after the dead-man switch is applied:
    ///         0 Normal, 1 Cautious, 2 Restricted, 3 Frozen.
    function effectiveLevel(address delegator) external view returns (uint8);
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.23;

import {CaveatEnforcer} from "@metamask/delegation-framework/enforcers/CaveatEnforcer.sol";
import {ModeCode} from "@metamask/delegation-framework/utils/Types.sol";
import {ExecutionLib} from "@erc7579/lib/ExecutionLib.sol";
import {Execution} from "@erc7579/interfaces/IERC7579Account.sol";
import {ModeLib, CallType, CALLTYPE_SINGLE, CALLTYPE_BATCH} from "@erc7579/lib/ModeLib.sol";

import {ILockdownRegistry} from "../interfaces/ILockdownRegistry.sol";

/// @title AccuardLockdownEnforcer
/// @notice ERC-7710 caveat enforcer: the delegation can be redeemed only while the delegator's Accuard
///         lockdown level (from LockdownRegistry) is at or below the level named in the terms. Frozen always
///         blocks. Executions that call the registry, or the delegator account itself, are refused, so a
///         delegate cannot lower the delegator's level or turn off its dead-man switch, directly or through
///         the account's own self-call functions (upgrades, signer changes, nested redemptions).
///         Put this caveat on the root delegation: in a re-delegation chain, `_delegator` is each hop's account.
/// @dev Terms: abi.encodePacked(address registry, uint8 maxLevel), 21 bytes, maxLevel 0..2.
///      Works with single and batch call types. Any other call type (delegatecall) is refused.
///      Caps, allowlists and time limits are left to MetaMask's existing enforcers; combine them.
contract AccuardLockdownEnforcer is CaveatEnforcer {
    using ExecutionLib for bytes;
    using ModeLib for ModeCode;

    error InvalidTerms();
    error LockdownActive(uint8 level, uint8 maxLevel);
    error RegistryCallBlocked();
    error SelfCallBlocked();
    error UnsupportedCallType();

    function beforeHook(
        bytes calldata _terms,
        bytes calldata,
        ModeCode _mode,
        bytes calldata _executionCallData,
        bytes32,
        address _delegator,
        address
    ) public view override {
        (address registry, uint8 maxLevel) = getTermsInfo(_terms);
        uint8 lvl = ILockdownRegistry(registry).effectiveLevel(_delegator);
        if (lvl >= 3 || lvl > maxLevel) revert LockdownActive(lvl, maxLevel);

        CallType callType = _mode.getCallType();
        if (callType == CALLTYPE_SINGLE) {
            (address target,,) = _executionCallData.decodeSingle();
            if (target == registry) revert RegistryCallBlocked();
            if (target == _delegator) revert SelfCallBlocked();
        } else if (callType == CALLTYPE_BATCH) {
            Execution[] calldata executions = _executionCallData.decodeBatch();
            for (uint256 i = 0; i < executions.length; ++i) {
                if (executions[i].target == registry) revert RegistryCallBlocked();
                if (executions[i].target == _delegator) revert SelfCallBlocked();
            }
        } else {
            revert UnsupportedCallType();
        }
    }

    function getTermsInfo(bytes calldata _terms) public pure returns (address registry, uint8 maxLevel) {
        if (_terms.length != 21) revert InvalidTerms();
        registry = address(bytes20(_terms[:20]));
        maxLevel = uint8(_terms[20]);
        if (registry == address(0) || maxLevel > 2) revert InvalidTerms();
    }
}

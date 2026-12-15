// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.23;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {CaveatEnforcer} from "@metamask/delegation-framework/enforcers/CaveatEnforcer.sol";
import {ModeCode} from "@metamask/delegation-framework/utils/Types.sol";
import {ExecutionLib} from "@erc7579/lib/ExecutionLib.sol";

/// @title AccuardCosignEnforcer
/// @notice ERC-7710 caveat enforcer: an execution whose amount is above the threshold in the terms needs the
///         Accuard firewall's EIP-712 co-signature in the caveat args.
///
///         Amount of an execution: its native value, or for ERC-20 `transfer`, `approve`,
///         `increaseAllowance` and `transferFrom` calldata, the larger of the value and the token amount.
///         Any other non-empty calldata cannot be read, so it counts as unbounded and always needs a
///         co-signature (unless the threshold is type(uint256).max).
///
///         The threshold is one number for native value and token amounts. Use one delegation per asset, and
///         pin the target with MetaMask's AllowedTargetsEnforcer, so the unit is unambiguous.
/// @dev Terms: abi.encodePacked(address signer, uint256 threshold), 52 bytes.
///      Args:  abi.encode(uint256 deadline, bytes32 salt, bytes signature).
///      Each co-signature works once per DelegationManager (state keyed by msg.sender, as MetaMask's
///      enforcers do), so it cannot be replayed, and nobody else can burn it by calling this hook directly.
///      Single call type, default execution type only. ECDSA only in v0.1; see AccuardModule for the
///      hybrid post-quantum path.
contract AccuardCosignEnforcer is CaveatEnforcer {
    using ExecutionLib for bytes;

    bytes32 public constant COSIGN_TYPEHASH = keccak256(
        "DelegationCosign(address delegator,address redeemer,address target,uint256 value,bytes32 dataHash,bytes32 delegationHash,bytes32 salt,uint256 deadline)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes4 private constant TRANSFER = 0xa9059cbb;
    bytes4 private constant APPROVE = 0x095ea7b3;
    bytes4 private constant INCREASE_ALLOWANCE = 0x39509351;
    bytes4 private constant TRANSFER_FROM = 0x23b872dd;

    mapping(address delegationManager => mapping(bytes32 digest => bool)) public used;

    event CosignUsed(address indexed delegationManager, bytes32 indexed delegationHash, bytes32 digest);

    error InvalidTerms();
    error CosignRequired();
    error CosignExpired(uint256 deadline);
    error CosignAlreadyUsed();
    error InvalidCosignature();

    function beforeHook(
        bytes calldata _terms,
        bytes calldata _args,
        ModeCode _mode,
        bytes calldata _executionCallData,
        bytes32 _delegationHash,
        address _delegator,
        address _redeemer
    ) public override onlySingleCallTypeMode(_mode) onlyDefaultExecutionMode(_mode) {
        (address signer, uint256 threshold) = getTermsInfo(_terms);
        if (!_above(_executionCallData, threshold)) return;

        if (_args.length == 0) revert CosignRequired();
        (uint256 deadline, bytes32 salt, bytes memory signature) = abi.decode(_args, (uint256, bytes32, bytes));
        if (block.timestamp > deadline) revert CosignExpired(deadline);

        bytes32 digest = cosignDigest(_delegator, _redeemer, _executionCallData, _delegationHash, salt, deadline);
        _consume(signer, digest, signature, _delegationHash);
    }

    /// @notice The EIP-712 digest the firewall signs for one execution of one delegation.
    function cosignDigest(
        address delegator,
        address redeemer,
        bytes calldata executionCallData,
        bytes32 delegationHash,
        bytes32 salt,
        uint256 deadline
    ) public view returns (bytes32) {
        (address target, uint256 value, bytes calldata callData) = executionCallData.decodeSingle();
        // Same bytes as one abi.encode of all nine fields (all static), split to keep the stack shallow.
        bytes memory head = abi.encode(COSIGN_TYPEHASH, delegator, redeemer, target, value);
        bytes memory tail = abi.encode(keccak256(callData), delegationHash, salt, deadline);
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), keccak256(bytes.concat(head, tail))));
    }

    function _above(bytes calldata executionCallData, uint256 threshold) private pure returns (bool) {
        (, uint256 value, bytes calldata callData) = executionCallData.decodeSingle();
        return amountOf(value, callData) > threshold;
    }

    function _consume(address signer, bytes32 digest, bytes memory signature, bytes32 delegationHash) private {
        if (used[msg.sender][digest]) revert CosignAlreadyUsed();
        used[msg.sender][digest] = true;
        // No external call precedes this event (ecrecover below is a precompile); the lint misreads it.
        // forge-lint: disable-next-line(reentrancy-events)
        emit CosignUsed(msg.sender, delegationHash, digest);
        // Checked after the write; a bad signature reverts the whole hook, write and event included.
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != signer) revert InvalidCosignature();
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH, keccak256("AccuardCosignEnforcer"), keccak256("1"), block.chainid, address(this)
            )
        );
    }

    /// @notice The amount an execution is judged by. Unreadable calldata returns type(uint256).max.
    function amountOf(uint256 value, bytes calldata callData) public pure returns (uint256) {
        if (callData.length == 0) return value;
        if (callData.length < 4) return type(uint256).max;
        bytes4 sel = bytes4(callData[:4]);
        uint256 amount;
        if ((sel == TRANSFER || sel == APPROVE || sel == INCREASE_ALLOWANCE) && callData.length == 68) {
            amount = uint256(bytes32(callData[36:68]));
        } else if (sel == TRANSFER_FROM && callData.length == 100) {
            amount = uint256(bytes32(callData[68:100]));
        } else {
            return type(uint256).max;
        }
        return amount > value ? amount : value;
    }

    function getTermsInfo(bytes calldata _terms) public pure returns (address signer, uint256 threshold) {
        if (_terms.length != 52) revert InvalidTerms();
        signer = address(bytes20(_terms[:20]));
        threshold = uint256(bytes32(_terms[20:52]));
        if (signer == address(0)) revert InvalidTerms();
    }
}

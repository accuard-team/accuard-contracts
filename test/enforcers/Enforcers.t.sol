// SPDX-License-Identifier: UNLICENSED
// MetaMask's delegation framework pins solc =0.8.23, so the enforcers and their tests use it too.
pragma solidity 0.8.23;

import {Test} from "forge-std/Test.sol";
import {ModeCode} from "@metamask/delegation-framework/utils/Types.sol";
import {ExecutionLib} from "@erc7579/lib/ExecutionLib.sol";
import {Execution} from "@erc7579/interfaces/IERC7579Account.sol";
import {
    ModeLib,
    ModePayload,
    CALLTYPE_DELEGATECALL,
    EXECTYPE_DEFAULT,
    EXECTYPE_TRY,
    CALLTYPE_SINGLE,
    MODE_DEFAULT
} from "@erc7579/lib/ModeLib.sol";

import {LockdownRegistry} from "../../src/enforcers/LockdownRegistry.sol";
import {AccuardLockdownEnforcer} from "../../src/enforcers/AccuardLockdownEnforcer.sol";
import {AccuardCosignEnforcer} from "../../src/enforcers/AccuardCosignEnforcer.sol";

/// @dev The hooks are called the way MetaMask's DelegationManager calls them (msg.sender = the manager),
///      as MetaMask's own enforcer unit tests do. A full redemption through DelegationManager and a
///      DeleGator account is not part of v0.1's tests (see README, Known limits).
contract EnforcerTestBase is Test {
    address internal delegator = makeAddr("delegator");
    address internal redeemer = makeAddr("agent");
    address internal guardian = makeAddr("guardian");
    address internal manager = makeAddr("delegationManager");
    address internal token = makeAddr("token");
    address internal alice = makeAddr("alice");

    function single(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return ExecutionLib.encodeSingle(target, value, data);
    }
}

contract LockdownEnforcerTest is EnforcerTestBase {
    LockdownRegistry internal registry;
    AccuardLockdownEnforcer internal enforcer;
    address internal firewall = makeAddr("firewall");

    function setUp() public {
        registry = new LockdownRegistry();
        enforcer = new AccuardLockdownEnforcer();
        vm.startPrank(delegator);
        registry.setGuardian(guardian);
        registry.setFirewall(firewall);
        vm.stopPrank();
    }

    function terms(uint8 maxLevel) internal view returns (bytes memory) {
        return abi.encodePacked(address(registry), maxLevel);
    }

    function hook(bytes memory t, ModeCode mode, bytes memory exec) internal {
        vm.prank(manager);
        enforcer.beforeHook(t, "", mode, exec, bytes32(0), delegator, redeemer);
    }

    function test_normal_allows() public {
        hook(terms(1), ModeLib.encodeSimpleSingle(), single(token, 0, ""));
    }

    function test_levelAboveMax_blocks() public {
        vm.prank(guardian);
        registry.raise(delegator, 2);
        vm.expectRevert(abi.encodeWithSelector(AccuardLockdownEnforcer.LockdownActive.selector, 2, 1));
        hook(terms(1), ModeLib.encodeSimpleSingle(), single(token, 0, ""));
    }

    function test_frozen_alwaysBlocks() public {
        vm.prank(firewall);
        registry.raise(delegator, 3);
        vm.expectRevert(abi.encodeWithSelector(AccuardLockdownEnforcer.LockdownActive.selector, 3, 2));
        hook(terms(2), ModeLib.encodeSimpleSingle(), single(token, 0, ""));
    }

    function test_maxLevelAbove2_invalidTerms() public {
        vm.expectRevert(AccuardLockdownEnforcer.InvalidTerms.selector);
        hook(terms(3), ModeLib.encodeSimpleSingle(), single(token, 0, ""));
    }

    /// Attack: the delegate uses the delegation to call the registry as the delegator and lower the level.
    function test_attack_delegateCallsRegistry_blocked() public {
        bytes memory lower = abi.encodeCall(LockdownRegistry.lower, (0));
        vm.expectRevert(AccuardLockdownEnforcer.RegistryCallBlocked.selector);
        hook(terms(1), ModeLib.encodeSimpleSingle(), single(address(registry), 0, lower));
    }

    function test_attack_registryCallHiddenInBatch_blocked() public {
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution(token, 0, "");
        batch[1] = Execution(address(registry), 0, abi.encodeCall(LockdownRegistry.setHeartbeatTimeout, (0)));
        vm.expectRevert(AccuardLockdownEnforcer.RegistryCallBlocked.selector);
        hook(terms(1), ModeLib.encodeSimpleBatch(), ExecutionLib.encodeBatch(batch));
    }

    /// Attack: call the delegator account itself (upgrade, signer change, nested redemption) to reach the
    /// registry as the delegator.
    function test_attack_selfCallToDelegator_blocked() public {
        vm.expectRevert(AccuardLockdownEnforcer.SelfCallBlocked.selector);
        hook(terms(1), ModeLib.encodeSimpleSingle(), single(delegator, 0, hex"12345678"));
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution(token, 0, "");
        batch[1] = Execution(delegator, 0, hex"12345678");
        vm.expectRevert(AccuardLockdownEnforcer.SelfCallBlocked.selector);
        hook(terms(1), ModeLib.encodeSimpleBatch(), ExecutionLib.encodeBatch(batch));
    }

    function test_batch_allows() public {
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution(token, 0, "");
        batch[1] = Execution(alice, 1, "");
        hook(terms(0), ModeLib.encodeSimpleBatch(), ExecutionLib.encodeBatch(batch));
    }

    function test_delegatecallMode_blocked() public {
        ModeCode mode = ModeLib.encode(CALLTYPE_DELEGATECALL, EXECTYPE_DEFAULT, MODE_DEFAULT, ModePayload.wrap(0));
        vm.expectRevert(AccuardLockdownEnforcer.UnsupportedCallType.selector);
        hook(terms(1), mode, abi.encodePacked(token, bytes("")));
    }

    // ------------------------------------------------------------------ registry rules

    function test_registry_lowerOnlyByDelegator() public {
        vm.prank(guardian);
        registry.raise(delegator, 3);
        // guardian and firewall cannot lower: lower() always acts on msg.sender's own entry
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(LockdownRegistry.NotALowering.selector, 0, 0));
        registry.lower(0);
        assertEq(registry.effectiveLevel(delegator), 3);
        vm.prank(delegator);
        registry.lower(0);
        assertEq(registry.effectiveLevel(delegator), 0);
    }

    function test_registry_raiseByStranger_reverts() public {
        vm.prank(redeemer);
        vm.expectRevert(LockdownRegistry.NotAllowedToRaise.selector);
        registry.raise(delegator, 1);
    }

    function test_registry_deadManSwitch() public {
        vm.prank(delegator);
        registry.setHeartbeatTimeout(1 hours);
        vm.warp(vm.getBlockTimestamp() + 1 hours + 1);
        assertEq(registry.effectiveLevel(delegator), 2);
        vm.expectRevert(abi.encodeWithSelector(AccuardLockdownEnforcer.LockdownActive.selector, 2, 1));
        hook(terms(1), ModeLib.encodeSimpleSingle(), single(token, 0, ""));
        vm.prank(firewall);
        registry.heartbeat(delegator);
        assertEq(registry.effectiveLevel(delegator), 0);
    }

    function test_registry_heartbeatOnlyFirewall() public {
        vm.prank(guardian);
        vm.expectRevert(LockdownRegistry.NotFirewall.selector);
        registry.heartbeat(delegator);
    }
}

contract CosignEnforcerTest is EnforcerTestBase {
    AccuardCosignEnforcer internal enforcer;
    address internal signer;
    uint256 internal signerKey;
    bytes32 internal constant DELEGATION_HASH = keccak256("delegation");

    function setUp() public {
        enforcer = new AccuardCosignEnforcer();
        (signer, signerKey) = makeAddrAndKey("firewall");
    }

    function terms(uint256 threshold) internal view returns (bytes memory) {
        return abi.encodePacked(signer, threshold);
    }

    function args(bytes memory exec, bytes32 salt, uint256 deadline, uint256 key) internal view returns (bytes memory) {
        bytes32 digest = enforcer.cosignDigest(delegator, redeemer, exec, DELEGATION_HASH, salt, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encode(deadline, salt, abi.encodePacked(r, s, v));
    }

    function hook(bytes memory t, bytes memory a, bytes memory exec) internal {
        vm.prank(manager);
        enforcer.beforeHook(t, a, ModeLib.encodeSimpleSingle(), exec, DELEGATION_HASH, delegator, redeemer);
    }

    function transfer(uint256 amount) internal view returns (bytes memory) {
        return single(token, 0, abi.encodeWithSignature("transfer(address,uint256)", alice, amount));
    }

    function test_belowThreshold_noSignatureNeeded() public {
        hook(terms(100), "", transfer(100));
        hook(terms(100), "", single(alice, 100, ""));
    }

    function test_aboveThreshold_needsSignature() public {
        vm.expectRevert(AccuardCosignEnforcer.CosignRequired.selector);
        hook(terms(100), "", transfer(101));
    }

    function test_validSignature_passes_onceOnly() public {
        bytes memory exec = transfer(1_000);
        bytes memory a = args(exec, bytes32(uint256(1)), vm.getBlockTimestamp() + 1 hours, signerKey);
        hook(terms(100), a, exec);
        vm.expectRevert(AccuardCosignEnforcer.CosignAlreadyUsed.selector);
        hook(terms(100), a, exec);
    }

    function test_replayIsPerManager() public {
        bytes memory exec = transfer(1_000);
        bytes memory a = args(exec, bytes32(uint256(1)), vm.getBlockTimestamp() + 1 hours, signerKey);
        // Someone calling the hook directly cannot burn the signature for the real manager.
        enforcer.beforeHook(terms(100), a, ModeLib.encodeSimpleSingle(), exec, DELEGATION_HASH, delegator, redeemer);
        hook(terms(100), a, exec);
    }

    function test_wrongSigner_reverts() public {
        (, uint256 otherKey) = makeAddrAndKey("other");
        bytes memory exec = transfer(1_000);
        bytes memory a = args(exec, bytes32(uint256(1)), vm.getBlockTimestamp() + 1 hours, otherKey);
        vm.expectRevert(AccuardCosignEnforcer.InvalidCosignature.selector);
        hook(terms(100), a, exec);
    }

    function test_signatureForOtherExecution_reverts() public {
        bytes memory a = args(transfer(1_000), bytes32(uint256(1)), vm.getBlockTimestamp() + 1 hours, signerKey);
        vm.expectRevert(AccuardCosignEnforcer.InvalidCosignature.selector);
        hook(terms(100), a, transfer(2_000));
    }

    function test_expired_reverts() public {
        bytes memory exec = transfer(1_000);
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        bytes memory a = args(exec, bytes32(uint256(1)), d, signerKey);
        vm.warp(d + 1);
        vm.expectRevert(abi.encodeWithSelector(AccuardCosignEnforcer.CosignExpired.selector, d));
        hook(terms(100), a, exec);
    }

    function test_wrongChain_reverts() public {
        bytes memory exec = transfer(1_000);
        bytes memory a = args(exec, bytes32(uint256(1)), vm.getBlockTimestamp() + 1 hours, signerKey);
        vm.chainId(4663);
        vm.expectRevert(AccuardCosignEnforcer.InvalidCosignature.selector);
        hook(terms(100), a, exec);
    }

    function test_unreadableCalldata_alwaysNeedsSignature() public {
        bytes memory exec = single(token, 0, abi.encodeWithSignature("setApprovalForAll(address,bool)", alice, true));
        vm.expectRevert(AccuardCosignEnforcer.CosignRequired.selector);
        hook(terms(type(uint256).max - 1), "", exec);
    }

    function test_amountOf() public view {
        assertEq(enforcer.amountOf(5, ""), 5);
        assertEq(enforcer.amountOf(0, abi.encodeWithSignature("approve(address,uint256)", alice, 7)), 7);
        assertEq(
            enforcer.amountOf(0, abi.encodeWithSignature("transferFrom(address,address,uint256)", alice, alice, 9)), 9
        );
        assertEq(enforcer.amountOf(0, hex"a9059c"), type(uint256).max);
    }

    function test_tryMode_rejected() public {
        ModeCode mode = ModeLib.encode(CALLTYPE_SINGLE, EXECTYPE_TRY, MODE_DEFAULT, ModePayload.wrap(0));
        vm.prank(manager);
        vm.expectRevert("CaveatEnforcer:invalid-execution-type");
        enforcer.beforeHook(terms(0), "", mode, transfer(1), DELEGATION_HASH, delegator, redeemer);
    }

    function testFuzz_threshold(uint256 amount, uint256 threshold) public {
        amount = bound(amount, 0, type(uint128).max);
        threshold = bound(threshold, 0, type(uint128).max);
        if (amount > threshold) vm.expectRevert(AccuardCosignEnforcer.CosignRequired.selector);
        hook(terms(threshold), "", transfer(amount));
    }
}

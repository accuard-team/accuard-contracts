// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";
import {MockRouter} from "./mocks/Mocks.sol";

/// @notice Lockdown levels and the dead-man switch.
contract LockdownTest is Base {
    function test_raise_bySafeGuardianFirewall() public {
        asSafe(abi.encodeCall(AccuardModule.raiseLockdown, (AccuardModule.Level.Cautious)));
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Restricted);
        vm.prank(firewall);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        assertEq(uint8(module.level()), 3);
    }

    function test_raise_byAgentOrStranger_reverts() public {
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotAllowedToRaise.selector);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        vm.prank(attacker);
        vm.expectRevert(AccuardModule.NotAllowedToRaise.selector);
        module.raiseLockdown(AccuardModule.Level.Frozen);
    }

    function test_raise_sameOrLower_reverts() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Restricted);
        vm.prank(guardian);
        vm.expectRevert(AccuardModule.NotARaise.selector);
        module.raiseLockdown(AccuardModule.Level.Cautious);
    }

    /// Attack: lowering by anyone but the Safe.
    function test_attack_lowerByNonOwner_reverts() public {
        vm.prank(firewall);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        address[3] memory who = [agent, guardian, firewall];
        for (uint256 i; i < 3; ++i) {
            vm.prank(who[i]);
            vm.expectRevert(AccuardModule.NotSafe.selector);
            module.lowerLockdown(AccuardModule.Level.Frozen, AccuardModule.Level.Normal);
        }
    }

    function test_lower_bySafe_mustBeScheduled() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.LooseningMustBeScheduled.selector);
        module.lowerLockdown(AccuardModule.Level.Frozen, AccuardModule.Level.Normal);

        loosen(abi.encodeCall(AccuardModule.lowerLockdown, (AccuardModule.Level.Frozen, AccuardModule.Level.Normal)));
        assertEq(uint8(module.level()), 0);
    }

    /// A lowering scheduled before an incident cannot undo a freeze raised during it.
    function test_staleLoweringCannotUndoLaterFreeze() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Cautious);
        bytes memory call =
            abi.encodeCall(AccuardModule.lowerLockdown, (AccuardModule.Level.Cautious, AccuardModule.Level.Normal));
        vm.prank(address(safe));
        module.scheduleChange(call);
        vm.prank(firewall);
        module.raiseLockdown(AccuardModule.Level.Frozen); // incident
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.prank(address(safe));
        vm.expectRevert(
            abi.encodeWithSelector(
                AccuardModule.LockdownChanged.selector, AccuardModule.Level.Cautious, AccuardModule.Level.Frozen
            )
        );
        module.applyChange(call, 1);
        assertEq(uint8(module.level()), 3);
    }

    function test_cautious_halvesLimits() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Cautious);
        AccuardModule.TokenPolicy memory p = module.effectiveTokenPolicy(address(usdc));
        assertEq(p.maxPerTx, 500e6);
        assertEq(p.dailyCap, 1_500e6);
        assertEq(p.cosignAbove, 250e6);
        assertEq(p.queueAbove, 50e6);

        vm.expectPartialRevert(AccuardModule.MaxPerTxExceeded.selector);
        execCosigned(address(usdc), 0, transferData(alice, 600e6));
        vm.expectRevert(AccuardModule.CosignRequired.selector);
        exec(address(usdc), 0, transferData(alice, 300e6));
        execCosigned(address(usdc), 0, transferData(alice, 500e6));
        execCosigned(address(usdc), 0, transferData(alice, 500e6));
        execCosigned(address(usdc), 0, transferData(alice, 500e6));
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 1));
    }

    function test_restricted_rules() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Restricted);

        // allowlisted recipient: fine
        exec(address(usdc), 0, transferData(alice, 100e6));
        // unlisted, even if paid before: refused
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        exec(address(usdc), 0, transferData(bob, 1e6));
        // approvals: refused (revocations still allowed)
        vm.expectRevert(AccuardModule.ApprovalsRestricted.selector);
        exec(address(usdc), 0, approveData(address(router), 1e6));
        exec(address(usdc), 0, approveData(address(router), 0));
        // contract calls: refused
        vm.expectRevert(AccuardModule.ContractCallsRestricted.selector);
        exec(address(router), 0, abi.encodeCall(MockRouter.poke, ()));
    }

    function test_frozen_blocksEverything() public {
        vm.prank(firewall);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        vm.expectRevert(AccuardModule.LockdownFrozen.selector);
        exec(alice, 1, "");
        vm.expectRevert(AccuardModule.LockdownFrozen.selector);
        exec(address(usdc), 0, approveData(address(router), 0));
    }

    // ------------------------------------------------------------------ dead-man switch

    function test_staleHeartbeat_forcesRestricted() public {
        exec(address(usdc), 0, transferData(bob, 50e6)); // bob paid once
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        assertEq(uint8(module.effectiveLevel()), 2);
        assertEq(uint8(module.level()), 0, "stored level unchanged");
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        exec(address(usdc), 0, transferData(bob, 1e6));
        // allowlisted recipients still work: fail closed, not fail dead
        exec(address(usdc), 0, transferData(alice, 1e6));
    }

    function test_heartbeat_restoresLevel() public {
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertEq(uint8(module.effectiveLevel()), 2);
        vm.prank(firewall);
        module.heartbeat();
        assertEq(uint8(module.effectiveLevel()), 0);
    }

    function test_heartbeat_onlyFirewall() public {
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotFirewall.selector);
        module.heartbeat();
    }

    function test_staleHeartbeat_doesNotLowerFrozen() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Frozen);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertEq(uint8(module.effectiveLevel()), 3);
    }

    /// A co-signed move counts as a heartbeat, but only after it passed the checks at the stale level.
    function test_cosignedMove_isHeartbeat() public {
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertEq(uint8(module.effectiveLevel()), 2);
        execCosigned(address(usdc), 0, transferData(alice, 900e6)); // allowlisted, so allowed in Restricted
        assertEq(module.lastHeartbeat(), vm.getBlockTimestamp());
        assertEq(uint8(module.effectiveLevel()), 0);
    }

    function test_cosignDoesNotHelpItsOwnCallPastDeadMan() public {
        exec(address(usdc), 0, transferData(bob, 50e6));
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        execCosigned(address(usdc), 0, transferData(bob, 600e6));
    }

    /// With no firewall configured, a co-signature (from the verifier key) does not count as a heartbeat,
    /// so removing the firewall reliably trips the switch.
    function test_cosignWithoutFirewall_noHeartbeat() public {
        asSafe(abi.encodeCall(AccuardModule.setFirewall, (address(0))));
        uint64 before = module.lastHeartbeat();
        vm.warp(vm.getBlockTimestamp() + 1 hours);
        execCosigned(address(usdc), 0, transferData(alice, 900e6));
        assertEq(module.lastHeartbeat(), before);
    }

    function test_firewallRemoved_failsClosed() public {
        asSafe(abi.encodeCall(AccuardModule.setFirewall, (address(0))));
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        assertEq(uint8(module.effectiveLevel()), 2);
    }
}

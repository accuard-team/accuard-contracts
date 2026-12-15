// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";
import {MockRouter} from "./mocks/Mocks.sol";

/// @notice Tightening is instant; loosening waits loosenDelay and can be cancelled.
contract LooseningTest is Base {
    function bigger() internal pure returns (AccuardModule.TokenPolicy memory p) {
        p = AccuardModule.TokenPolicy({maxPerTx: 2_000e6, dailyCap: 10_000e6, cosignAbove: 500e6, queueAbove: 100e6});
    }

    function smaller() internal pure returns (AccuardModule.TokenPolicy memory p) {
        p = AccuardModule.TokenPolicy({maxPerTx: 100e6, dailyCap: 200e6, cosignAbove: 50e6, queueAbove: 10e6});
    }

    function test_tightening_isInstant() public {
        asSafe(abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), smaller())));
        assertEq(module.tokenPolicy(address(usdc)).maxPerTx, 100e6);
        asSafe(abi.encodeCall(AccuardModule.setAllowlisted, (alice, false)));
        asSafe(abi.encodeCall(AccuardModule.setAllowUnlistedRecipients, (false)));
        asSafe(abi.encodeCall(AccuardModule.setCallPermission, (address(router), MockRouter.poke.selector, 0)));
        asSafe(abi.encodeCall(AccuardModule.setHeartbeatTimeout, (1 hours)));
        asSafe(abi.encodeCall(AccuardModule.setLoosenDelay, (7 days)));
        asSafe(abi.encodeCall(AccuardModule.setQueueDelay, (3 days)));
        asSafe(abi.encodeCall(AccuardModule.setGuardian, (attacker)));
        assertEq(module.loosenDelay(), 7 days);
    }

    /// Attack: loosen before the delay (a compromised dashboard asking the Safe to raise a cap now).
    function test_attack_looseningDirectly_reverts() public {
        bytes[7] memory calls = [
            abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), bigger())),
            abi.encodeCall(AccuardModule.setAllowlisted, (attacker, true)),
            abi.encodeCall(AccuardModule.setCallPermission, (address(router), MockRouter.pull.selector, 1)),
            abi.encodeCall(AccuardModule.setCallPermission, (address(router), MockRouter.bigSwap.selector, 1)),
            abi.encodeCall(AccuardModule.setHeartbeatTimeout, (30 days)),
            abi.encodeCall(AccuardModule.setLoosenDelay, (1 hours)),
            abi.encodeCall(AccuardModule.setAgent, (attacker))
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(address(safe));
            (bool ok, bytes memory ret) = address(module).call(calls[i]);
            assertFalse(ok);
            assertEq(bytes4(ret), AccuardModule.LooseningMustBeScheduled.selector);
        }
    }

    function test_lowerCosignThreshold_isTightening_raiseIsLoosening() public {
        AccuardModule.TokenPolicy memory p = module.tokenPolicy(address(usdc));
        p.cosignAbove = 0;
        asSafe(abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), p)));
        p.cosignAbove = 1;
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.LooseningMustBeScheduled.selector);
        module.setTokenPolicy(address(usdc), p);
    }

    function test_scheduled_applyBeforeDelay_reverts() public {
        bytes memory call = abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), bigger()));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        uint64 eta = module.changeEta(id);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ChangeNotReady.selector, eta));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_scheduled_applyAfterDelay_takesEffect() public {
        loosen(abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), bigger())));
        assertEq(module.tokenPolicy(address(usdc)).maxPerTx, 2_000e6);
        execCosigned(address(usdc), 0, transferData(alice, 2_000e6));
    }

    function test_scheduled_allowlistAfterDelay() public {
        loosen(abi.encodeCall(AccuardModule.setAllowlisted, (bob, true)));
        assertTrue(module.isAllowlisted(bob));
    }

    function test_scheduled_cancel() public {
        bytes memory call = abi.encodeCall(AccuardModule.setTokenPolicy, (address(usdc), bigger()));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        asSafe(abi.encodeCall(AccuardModule.cancelChange, (id)));
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.UnknownChange.selector, id));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_cancelChange_onlySafe() public {
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(abi.encodeCall(AccuardModule.setAllowlisted, (bob, true)));
        vm.prank(guardian);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.cancelChange(id);
    }

    function test_scheduled_expires() public {
        bytes memory call = abi.encodeCall(AccuardModule.setAllowlisted, (bob, true));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        uint64 eta = module.changeEta(id);
        vm.warp(eta + 7 days + 1);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ChangeExpired.selector, eta));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_schedule_onlySafe() public {
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.scheduleChange(abi.encodeCall(AccuardModule.setAllowlisted, (attacker, true)));
    }

    function test_schedule_onlyConfigCalls() public {
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.NotAConfigCall.selector);
        module.scheduleChange(abi.encodeCall(AccuardModule.execute, (alice, 1, "", 0, 0, "")));
    }

    function test_scheduleThroughRealSafeTx() public {
        bytes memory call = abi.encodeCall(AccuardModule.setAllowlisted, (bob, true));
        safeExec(address(module), 0, abi.encodeCall(AccuardModule.scheduleChange, (call)));
        vm.warp(vm.getBlockTimestamp() + 2 days);
        safeExec(address(module), 0, abi.encodeCall(AccuardModule.applyChange, (call, 1)));
        assertTrue(module.isAllowlisted(bob));
    }

    /// Only the Safe applies a due change, so a stale loosening cannot be pushed through by someone else.
    function test_applyChange_onlySafe() public {
        bytes memory call = abi.encodeCall(AccuardModule.setAllowlisted, (bob, true));
        vm.prank(address(safe));
        module.scheduleChange(call);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.applyChange(call, 1);
    }

    function test_addingValueFlag_isLoosening() public {
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.LooseningMustBeScheduled.selector);
        module.setCallPermission(address(router), MockRouter.bigSwap.selector, 7);
    }

    function test_applyingOnlyWorksForScheduledCall() public {
        // Outside applyChange, the module calling itself is not authorised.
        vm.prank(address(module));
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.setAllowlisted(attacker, true);
    }

    function test_loosenDelayBounds() public {
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.InvalidConfig.selector);
        module.setLoosenDelay(31 days);
    }

    function test_agentRotation_disableNowReplaceLater() public {
        asSafe(abi.encodeCall(AccuardModule.setAgent, (address(0))));
        address newAgent = makeAddr("newAgent");
        loosen(abi.encodeCall(AccuardModule.setAgent, (newAgent)));
        assertEq(module.agent(), newAgent);
    }
}

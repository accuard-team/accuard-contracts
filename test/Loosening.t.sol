// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {DrawletModule} from "../src/DrawletModule.sol";
import {MockRouter} from "./mocks/Mocks.sol";

/// @notice Tightening is instant; loosening waits loosenDelay and can be cancelled.
contract LooseningTest is Base {
    function bigger() internal pure returns (DrawletModule.TokenPolicy memory p) {
        p = DrawletModule.TokenPolicy({maxPerTx: 2_000e6, dailyCap: 10_000e6, cosignAbove: 500e6, queueAbove: 100e6});
    }

    function smaller() internal pure returns (DrawletModule.TokenPolicy memory p) {
        p = DrawletModule.TokenPolicy({maxPerTx: 100e6, dailyCap: 200e6, cosignAbove: 50e6, queueAbove: 10e6});
    }

    function test_tightening_isInstant() public {
        asSafe(abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), smaller())));
        assertEq(module.tokenPolicy(address(usdc)).maxPerTx, 100e6);
        asSafe(abi.encodeCall(DrawletModule.setAllowlisted, (alice, false)));
        asSafe(abi.encodeCall(DrawletModule.setAllowUnlistedRecipients, (false)));
        asSafe(abi.encodeCall(DrawletModule.setCallPermission, (address(router), MockRouter.poke.selector, 0)));
        asSafe(abi.encodeCall(DrawletModule.setHeartbeatTimeout, (1 hours)));
        asSafe(abi.encodeCall(DrawletModule.setLoosenDelay, (7 days)));
        asSafe(abi.encodeCall(DrawletModule.setQueueDelay, (3 days)));
        asSafe(abi.encodeCall(DrawletModule.setGuardian, (attacker)));
        assertEq(module.loosenDelay(), 7 days);
    }

    /// Attack: loosen before the delay (a compromised dashboard asking the Safe to raise a cap now).
    function test_attack_looseningDirectly_reverts() public {
        bytes[7] memory calls = [
            abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), bigger())),
            abi.encodeCall(DrawletModule.setAllowlisted, (attacker, true)),
            abi.encodeCall(DrawletModule.setCallPermission, (address(router), MockRouter.pull.selector, 1)),
            abi.encodeCall(DrawletModule.setCallPermission, (address(router), MockRouter.bigSwap.selector, 1)),
            abi.encodeCall(DrawletModule.setHeartbeatTimeout, (30 days)),
            abi.encodeCall(DrawletModule.setLoosenDelay, (1 hours)),
            abi.encodeCall(DrawletModule.setAgent, (attacker))
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(address(safe));
            (bool ok, bytes memory ret) = address(module).call(calls[i]);
            assertFalse(ok);
            assertEq(bytes4(ret), DrawletModule.LooseningMustBeScheduled.selector);
        }
    }

    function test_lowerCosignThreshold_isTightening_raiseIsLoosening() public {
        DrawletModule.TokenPolicy memory p = module.tokenPolicy(address(usdc));
        p.cosignAbove = 0;
        asSafe(abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), p)));
        p.cosignAbove = 1;
        vm.prank(address(safe));
        vm.expectRevert(DrawletModule.LooseningMustBeScheduled.selector);
        module.setTokenPolicy(address(usdc), p);
    }

    function test_scheduled_applyBeforeDelay_reverts() public {
        bytes memory call = abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), bigger()));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        uint64 eta = module.changeEta(id);
        vm.warp(eta - 1);
        vm.expectRevert(abi.encodeWithSelector(DrawletModule.ChangeNotReady.selector, eta));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_scheduled_applyAfterDelay_takesEffect() public {
        loosen(abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), bigger())));
        assertEq(module.tokenPolicy(address(usdc)).maxPerTx, 2_000e6);
        execCosigned(address(usdc), 0, transferData(alice, 2_000e6));
    }

    function test_scheduled_allowlistAfterDelay() public {
        loosen(abi.encodeCall(DrawletModule.setAllowlisted, (bob, true)));
        assertTrue(module.isAllowlisted(bob));
    }

    function test_scheduled_cancel() public {
        bytes memory call = abi.encodeCall(DrawletModule.setTokenPolicy, (address(usdc), bigger()));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        asSafe(abi.encodeCall(DrawletModule.cancelChange, (id)));
        vm.warp(vm.getBlockTimestamp() + 3 days);
        vm.expectRevert(abi.encodeWithSelector(DrawletModule.UnknownChange.selector, id));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_cancelChange_onlySafe() public {
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(abi.encodeCall(DrawletModule.setAllowlisted, (bob, true)));
        vm.prank(guardian);
        vm.expectRevert(DrawletModule.NotSafe.selector);
        module.cancelChange(id);
    }

    function test_scheduled_expires() public {
        bytes memory call = abi.encodeCall(DrawletModule.setAllowlisted, (bob, true));
        vm.prank(address(safe));
        bytes32 id = module.scheduleChange(call);
        uint64 eta = module.changeEta(id);
        vm.warp(eta + 7 days + 1);
        vm.expectRevert(abi.encodeWithSelector(DrawletModule.ChangeExpired.selector, eta));
        vm.prank(address(safe));
        module.applyChange(call, 1);
    }

    function test_schedule_onlySafe() public {
        vm.prank(agent);
        vm.expectRevert(DrawletModule.NotSafe.selector);
        module.scheduleChange(abi.encodeCall(DrawletModule.setAllowlisted, (attacker, true)));
    }

    function test_schedule_onlyConfigCalls() public {
        vm.prank(address(safe));
        vm.expectRevert(DrawletModule.NotAConfigCall.selector);
        module.scheduleChange(abi.encodeCall(DrawletModule.execute, (alice, 1, "", 0, 0, "")));
    }

    function test_scheduleThroughRealSafeTx() public {
        bytes memory call = abi.encodeCall(DrawletModule.setAllowlisted, (bob, true));
        safeExec(address(module), 0, abi.encodeCall(DrawletModule.scheduleChange, (call)));
        vm.warp(vm.getBlockTimestamp() + 2 days);
        safeExec(address(module), 0, abi.encodeCall(DrawletModule.applyChange, (call, 1)));
        assertTrue(module.isAllowlisted(bob));
    }

    /// Only the Safe applies a due change, so a stale loosening cannot be pushed through by someone else.
    function test_applyChange_onlySafe() public {
        bytes memory call = abi.encodeCall(DrawletModule.setAllowlisted, (bob, true));
        vm.prank(address(safe));
        module.scheduleChange(call);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.prank(agent);
        vm.expectRevert(DrawletModule.NotSafe.selector);
        module.applyChange(call, 1);
    }

    function test_addingValueFlag_isLoosening() public {
        vm.prank(address(safe));
        vm.expectRevert(DrawletModule.LooseningMustBeScheduled.selector);
        module.setCallPermission(address(router), MockRouter.bigSwap.selector, 7);
    }

    function test_applyingOnlyWorksForScheduledCall() public {
        // Outside applyChange, the module calling itself is not authorised.
        vm.prank(address(module));
        vm.expectRevert(DrawletModule.NotSafe.selector);
        module.setAllowlisted(attacker, true);
    }

    function test_loosenDelayBounds() public {
        vm.prank(address(safe));
        vm.expectRevert(DrawletModule.InvalidConfig.selector);
        module.setLoosenDelay(31 days);
    }

    function test_agentRotation_disableNowReplaceLater() public {
        asSafe(abi.encodeCall(DrawletModule.setAgent, (address(0))));
        address newAgent = makeAddr("newAgent");
        loosen(abi.encodeCall(DrawletModule.setAgent, (newAgent)));
        assertEq(module.agent(), newAgent);
    }
}

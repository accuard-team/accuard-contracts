// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";

/// @notice The delay queue for first payments to unlisted recipients.
contract QueueTest is Base {
    bytes internal data;

    function setUp() public override {
        super.setUp();
        data = transferData(bob, 300e6); // above queueAbove (100e6), below cosignAbove (500e6)
    }

    function queue() internal returns (uint256 id) {
        id = exec(address(usdc), 0, data);
        assertEq(id, 1);
        assertEq(usdc.balanceOf(bob), 0);
    }

    function test_firstPaymentAboveThreshold_isQueued() public {
        uint256 id = queue();
        (bytes32 h, uint64 at, uint64 exp, bool cosigned) = module.queuedPayments(id);
        assertFalse(cosigned);
        assertEq(h, keccak256(abi.encode(address(usdc), uint256(0), keccak256(data))));
        assertEq(at, vm.getBlockTimestamp() + 1 days);
        assertEq(exp, at + 3 days);
        assertEq(module.spentInWindow(address(usdc)), 0, "queued payments do not spend yet");
    }

    function test_executeBeforeDelay_reverts() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 1 days - 1);
        vm.prank(agent);
        vm.expectPartialRevert(AccuardModule.QueuedPaymentNotReady.selector);
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_executeAfterDelay_runs() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(id, address(usdc), 0, data);
        assertEq(usdc.balanceOf(bob), 300e6);
        assertTrue(module.isKnownRecipient(bob, address(usdc)));
        assertFalse(module.isKnownRecipient(bob, address(0)), "known per token");
        assertEq(module.spentInWindow(address(usdc)), 300e6);

        // Paid before: the next payment to bob is not queued.
        assertEq(exec(address(usdc), 0, data), 0);
        assertEq(usdc.balanceOf(bob), 600e6);
    }

    function test_executeTwice_reverts() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(id, address(usdc), 0, data);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.UnknownQueuedPayment.selector, id));
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_executeWithDifferentCall_reverts() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        vm.expectRevert(AccuardModule.QueuedPaymentMismatch.selector);
        module.executeQueued(id, address(usdc), 0, transferData(attacker, 300e6));
    }

    function test_expired_reverts() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 4 days + 1);
        vm.prank(agent);
        vm.expectPartialRevert(AccuardModule.QueuedPaymentExpired.selector);
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_cancelBySafe() public {
        uint256 id = queue();
        asSafe(abi.encodeCall(AccuardModule.cancelQueued, (id)));
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.UnknownQueuedPayment.selector, id));
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_cancelThroughRealSafeTx() public {
        uint256 id = queue();
        safeExec(address(module), 0, abi.encodeCall(AccuardModule.cancelQueued, (id)));
        (, uint64 at,,) = module.queuedPayments(id);
        assertEq(at, 0);
    }

    function test_cancelByGuardian() public {
        uint256 id = queue();
        vm.prank(guardian);
        module.cancelQueued(id);
        (, uint64 at,,) = module.queuedPayments(id);
        assertEq(at, 0);
    }

    function test_cancelByAgent_reverts() public {
        uint256 id = queue();
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafeOrGuardian.selector);
        module.cancelQueued(id);
    }

    function test_onlyAgentExecutesQueued() public {
        uint256 id = queue();
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(attacker);
        vm.expectRevert(AccuardModule.NotAgent.selector);
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_queuedThenRestricted_cannotExecute() public {
        uint256 id = queue();
        vm.prank(firewall);
        module.raiseLockdown(AccuardModule.Level.Restricted);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(firewall);
        module.heartbeat();
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_queuedPaymentStillCapped() public {
        uint256 id = queue();
        for (uint256 i; i < 6; ++i) {
            exec(address(usdc), 0, transferData(alice, 500e6));
        }
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(firewall);
        module.heartbeat();
        vm.prank(agent);
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        module.executeQueued(id, address(usdc), 0, data);
    }

    function test_restricted_noNewQueueEntries() public {
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Restricted);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        exec(address(usdc), 0, data);
    }

    function test_nativeFirstPayment_queued() public {
        uint256 id = exec(bob, 0.3 ether, "");
        assertEq(id, 1);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        uint256 before = bob.balance;
        vm.prank(agent);
        module.executeQueued(id, bob, 0.3 ether, "");
        assertEq(bob.balance - before, 0.3 ether);
    }

    /// Queued without a co-signature, then Cautious halves cosignAbove: it now needs one it never had.
    function test_queuedWithoutCosign_needsOneIfThresholdDrops() public {
        bytes memory mid = transferData(bob, 400e6); // above queueAbove, below cosignAbove (500e6)
        uint256 id = exec(address(usdc), 0, mid);
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Cautious); // cosignAbove -> 250e6
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        vm.expectRevert(AccuardModule.QueuedPaymentNeedsCosign.selector);
        module.executeQueued(id, address(usdc), 0, mid);
    }

    /// Known status for a cheap token does not let a payment of another token skip the queue.
    function test_attack_knownViaCheapToken_doesNotCarryOver() public {
        uint256 id = exec(address(usdc), 0, data);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(id, address(usdc), 0, data);
        assertTrue(module.isKnownRecipient(bob, address(usdc)));
        assertGt(exec(bob, 0.3 ether, ""), 0, "native payment to bob is still queued");
    }

    function test_forgetRecipient() public {
        uint256 id = exec(address(usdc), 0, data);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(id, address(usdc), 0, data);
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.forgetRecipient(bob, address(usdc));
        asSafe(abi.encodeCall(AccuardModule.forgetRecipient, (bob, address(usdc))));
        vm.prank(firewall);
        module.heartbeat();
        assertGt(exec(address(usdc), 0, data), 0, "queued again");
    }

    function test_cosignCheckedAtQueueTime() public {
        bytes memory big = transferData(bob, 900e6);
        vm.expectRevert(AccuardModule.CosignRequired.selector);
        exec(address(usdc), 0, big);
        uint256 id = execCosigned(address(usdc), 0, big);
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(id, address(usdc), 0, big);
        assertEq(usdc.balanceOf(bob), 900e6);
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";
import {MockRouter, FalseToken} from "./mocks/Mocks.sol";
import {IAllowanceTransfer} from "permit2/src/interfaces/IAllowanceTransfer.sol";
import {Enum} from "@safe-global/safe-smart-account/libraries/Enum.sol";

/// @notice Every spending rule, both ways, plus the attack cases.
contract AccuardModuleTest is Base {
    // ------------------------------------------------------------------ native

    function test_native_transferToAllowlisted() public {
        uint256 before = alice.balance;
        exec(alice, 0.4 ether, "");
        assertEq(alice.balance - before, 0.4 ether);
        assertEq(module.spentInWindow(address(0)), 0.4 ether);
        assertEq(module.nonce(), 1);
    }

    function test_native_overMaxPerTx_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.MaxPerTxExceeded.selector, address(0), 1.1 ether, 1 ether));
        exec(alice, 1.1 ether, "");
    }

    function test_native_overDailyCap_reverts() public {
        execCosigned(alice, 1 ether, "");
        execCosigned(alice, 1 ether, "");
        execCosigned(alice, 1 ether, "");
        vm.expectRevert(
            abi.encodeWithSelector(AccuardModule.DailyCapExceeded.selector, address(0), 3 ether, 0.1 ether, 3 ether)
        );
        exec(alice, 0.1 ether, "");
    }

    function test_native_notConfigured_reverts() public {
        AccuardModule.TokenPolicy memory zero;
        asSafe(abi.encodeCall(AccuardModule.setTokenPolicy, (address(0), zero)));
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.TokenNotConfigured.selector, address(0)));
        exec(alice, 0.1 ether, "");
    }

    function test_emptyCall_reverts() public {
        vm.expectRevert(AccuardModule.EmptyCall.selector);
        exec(alice, 0, "");
    }

    // ------------------------------------------------------------------ ERC-20 transfer

    function test_erc20_transferToAllowlisted() public {
        exec(address(usdc), 0, transferData(alice, 400e6));
        assertEq(usdc.balanceOf(alice), 400e6);
        assertEq(module.spentInWindow(address(usdc)), 400e6);
    }

    function test_erc20_overMaxPerTx_reverts() public {
        vm.expectPartialRevert(AccuardModule.MaxPerTxExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 1_001e6));
    }

    function test_erc20_unconfiguredToken_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.TokenNotConfigured.selector, address(weth)));
        exec(address(weth), 0, transferData(alice, 1));
    }

    function test_erc20_withValue_reverts() public {
        vm.expectRevert(AccuardModule.ValueWithTokenCall.selector);
        exec(address(usdc), 1, transferData(alice, 1));
    }

    function test_erc20_tokenReturningFalse_reverts() public {
        FalseToken ft = new FalseToken();
        loosen(abi.encodeCall(AccuardModule.setTokenPolicy, (address(ft), usdcPolicy())));
        vm.expectRevert(AccuardModule.TokenCallReturnedFalse.selector);
        exec(address(ft), 0, transferData(alice, 1));
    }

    function test_transferToZero_reverts() public {
        vm.expectRevert(AccuardModule.ZeroRecipient.selector);
        exec(address(usdc), 0, transferData(address(0), 1));
    }

    // ------------------------------------------------------------------ recipients

    function test_unlistedRecipient_strictMode_reverts() public {
        asSafe(abi.encodeCall(AccuardModule.setAllowUnlistedRecipients, (false)));
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, bob));
        exec(address(usdc), 0, transferData(bob, 1e6));
    }

    function test_unlistedRecipient_smallFirstPayment_runs() public {
        exec(address(usdc), 0, transferData(bob, 50e6));
        assertEq(usdc.balanceOf(bob), 50e6);
        assertFalse(module.isKnownRecipient(bob, address(usdc)), "a small payment does not vouch for the address");
    }

    /// Attack: pay a fresh address a small amount first, so the big payment no longer looks like a first one.
    function test_attack_smallPaymentThenBigPayment_stillQueued() public {
        exec(address(usdc), 0, transferData(attacker, 100e6)); // at queueAbove: runs
        uint256 id = exec(address(usdc), 0, transferData(attacker, 400e6));
        assertGt(id, 0, "second payment is queued");
        assertEq(usdc.balanceOf(attacker), 100e6);
    }

    /// Attack: drain to a fresh address in one go. Above queueAbove it is queued, not paid.
    function test_attack_drainToNewAddress_isQueued() public {
        uint256 id = execCosigned(address(usdc), 0, transferData(attacker, 900e6));
        assertEq(id, 1);
        assertEq(usdc.balanceOf(attacker), 0);
    }

    /// Attack: drain to a new address in many small payments. The daily cap stops it.
    function test_attack_drainInSmallPayments_cappedByWindow() public {
        for (uint256 i; i < 30; ++i) {
            address fresh = address(uint160(0x1000 + i));
            exec(address(usdc), 0, transferData(fresh, 100e6));
        }
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(address(0x9999), 100e6));
        assertEq(module.spentInWindow(address(usdc)), 3_000e6);
    }

    // ------------------------------------------------------------------ approvals

    function test_approve_allowlistedSpender_countsAgainstCap() public {
        exec(address(usdc), 0, approveData(address(router), 300e6));
        assertEq(usdc.allowance(address(safe), address(router)), 300e6);
        assertEq(module.spentInWindow(address(usdc)), 300e6);
    }

    /// Attack: unlimited approval (type(uint256).max).
    function test_attack_unlimitedApprove_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.UnlimitedApproval.selector, type(uint256).max));
        exec(address(usdc), 0, approveData(address(router), type(uint256).max));
    }

    function test_approve_atTwoTo128_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.UnlimitedApproval.selector, uint256(2 ** 128)));
        exec(address(usdc), 0, approveData(address(router), 2 ** 128));
    }

    function test_approve_unlistedSpender_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.SpenderNotAllowlisted.selector, attacker));
        exec(address(usdc), 0, approveData(attacker, 1e6));
    }

    function test_approve_revokeToZero_anySpender() public {
        exec(address(usdc), 0, approveData(attacker, 0));
        assertEq(module.spentInWindow(address(usdc)), 0);
    }

    function test_increaseAllowance_countsAndChecks() public {
        exec(address(usdc), 0, abi.encodeWithSignature("increaseAllowance(address,uint256)", address(router), 200e6));
        assertEq(usdc.allowance(address(safe), address(router)), 200e6);
        assertEq(module.spentInWindow(address(usdc)), 200e6);

        vm.expectRevert(abi.encodeWithSelector(AccuardModule.SpenderNotAllowlisted.selector, attacker));
        exec(address(usdc), 0, abi.encodeWithSignature("increaseAllowance(address,uint256)", attacker, 1));

        vm.expectPartialRevert(AccuardModule.UnlimitedApproval.selector);
        exec(address(usdc), 0, abi.encodeWithSignature("increaseAllowance(address,uint256)", address(router), 2 ** 255));
    }

    /// Attack: build up an allowance with increaseAllowance over several days, then pull it all at once.
    function test_attack_increaseAllowanceAccumulation_blocked() public {
        bytes memory inc = abi.encodeWithSignature("increaseAllowance(address,uint256)", address(router), 400e6);
        exec(address(usdc), 0, inc);
        vm.warp(vm.getBlockTimestamp() + 25 hours);
        vm.prank(firewall);
        module.heartbeat();
        exec(address(usdc), 0, inc); // 800e6 total, still <= maxPerTx
        vm.warp(vm.getBlockTimestamp() + 25 hours);
        vm.prank(firewall);
        module.heartbeat();
        vm.expectRevert(
            abi.encodeWithSelector(AccuardModule.MaxPerTxExceeded.selector, address(usdc), 1_200e6, 1_000e6)
        );
        exec(address(usdc), 0, inc);
    }

    /// Attack: a spender drains through an allowance. It can take only what was approved, and that was capped.
    function test_attack_spenderPullsOnlyApprovedAmount() public {
        exec(address(usdc), 0, approveData(address(router), 300e6));
        router.pull(address(usdc), address(safe), 300e6);
        vm.expectRevert();
        router.pull(address(usdc), address(safe), 1);
    }

    /// Attack: setApprovalForAll is refused on any target, whatever the policy says.
    function test_attack_setApprovalForAll_reverts() public {
        bytes memory data = abi.encodeWithSignature("setApprovalForAll(address,bool)", address(router), true);
        vm.expectRevert(AccuardModule.ApprovalForAllBlocked.selector);
        exec(address(usdc), 0, data);
        vm.expectRevert(AccuardModule.ApprovalForAllBlocked.selector);
        exec(address(router), 0, data);
    }

    function test_setApprovalForAll_cannotBePermitted() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ReservedSelector.selector, bytes4(0xa22cb465)));
        asSafe(abi.encodeCall(AccuardModule.setCallPermission, (address(router), bytes4(0xa22cb465), 0)));
    }

    // ------------------------------------------------------------------ transferFrom

    /// Attack: transferFrom pulling funds out. It is a spend: recipient rules and caps apply.
    function test_attack_transferFrom_toAttacker_isQueuedOrCapped() public {
        bytes memory data =
            abi.encodeWithSignature("transferFrom(address,address,uint256)", address(safe), attacker, 1_000e6);
        uint256 id = execCosigned(address(usdc), 0, data);
        assertGt(id, 0, "queued, not paid");

        asSafe(abi.encodeCall(AccuardModule.setAllowUnlistedRecipients, (false)));
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.RecipientNotAllowlisted.selector, attacker));
        execCosigned(address(usdc), 0, data);
    }

    function test_transferFrom_countsAgainstCap() public {
        // The Safe approves itself (owner action), then the agent moves via transferFrom.
        safeExec(address(usdc), 0, approveData(address(safe), 500e6));
        exec(
            address(usdc),
            0,
            abi.encodeWithSignature("transferFrom(address,address,uint256)", address(safe), alice, 400e6)
        );
        assertEq(usdc.balanceOf(alice), 400e6);
        assertEq(module.spentInWindow(address(usdc)), 400e6);
    }

    // ------------------------------------------------------------------ Permit2

    function permit2Approve(address token, address spender, uint160 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(IAllowanceTransfer.approve.selector, token, spender, amount, uint48(0xffffffff));
    }

    function test_permit2_approve_allowlistedSpender() public {
        exec(permit2, 0, permit2Approve(address(usdc), address(router), 250e6));
        (uint160 amount,,) = IAllowanceTransfer(permit2).allowance(address(safe), address(usdc), address(router));
        assertEq(amount, 250e6);
        assertEq(module.spentInWindow(address(usdc)), 250e6);
    }

    /// Attack: unlimited Permit2 approval (type(uint160).max is Permit2's "unlimited").
    function test_attack_permit2UnlimitedApprove_reverts() public {
        vm.expectPartialRevert(AccuardModule.UnlimitedApproval.selector);
        exec(permit2, 0, permit2Approve(address(usdc), address(router), type(uint160).max));
    }

    function test_attack_permit2ApproveToAttacker_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.SpenderNotAllowlisted.selector, attacker));
        exec(permit2, 0, permit2Approve(address(usdc), attacker, 1e6));
    }

    function test_permit2_approveUnconfiguredToken_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.TokenNotConfigured.selector, address(weth)));
        exec(permit2, 0, permit2Approve(address(weth), address(router), 1));
    }

    function test_permit2_otherSelectors_reverts() public {
        bytes memory data = abi.encodeWithSignature(
            "transferFrom(address,address,uint160,address)", address(safe), attacker, uint160(1), address(usdc)
        );
        vm.expectPartialRevert(AccuardModule.Permit2CallBlocked.selector);
        exec(permit2, 0, data);
    }

    function test_permit2_cannotBeGivenCallPermission() public {
        bytes memory call = abi.encodeCall(AccuardModule.setCallPermission, (permit2, bytes4(0x12345678), 1));
        vm.prank(address(safe));
        module.scheduleChange(call);
        vm.warp(vm.getBlockTimestamp() + 2 days);
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.InvalidConfig.selector);
        module.applyChange(call, 1);
    }

    // ------------------------------------------------------------------ contract calls

    function test_call_permittedSelector() public {
        exec(address(router), 0, abi.encodeCall(MockRouter.poke, ()));
        assertEq(router.pokes(), 1);
    }

    function test_call_permittedSelectorWithValue_countsNative() public {
        exec(address(router), 0.2 ether, abi.encodeCall(MockRouter.poke, ()));
        assertEq(module.spentInWindow(address(0)), 0.2 ether);
    }

    function test_call_valueWithoutValueFlag_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(
                AccuardModule.ValueNotPermitted.selector, address(router), MockRouter.bigSwap.selector
            )
        );
        execCosigned(address(router), 1, abi.encodeCall(MockRouter.bigSwap, ()));
    }

    function test_call_otherSelector_reverts() public {
        vm.expectRevert(
            abi.encodeWithSelector(AccuardModule.CallNotAllowed.selector, address(router), MockRouter.pull.selector)
        );
        exec(address(router), 0, abi.encodeCall(MockRouter.pull, (address(usdc), address(safe), 1)));
    }

    function test_call_unknownTarget_reverts() public {
        vm.expectPartialRevert(AccuardModule.CallNotAllowed.selector);
        exec(attacker, 0, abi.encodeWithSignature("anything()"));
    }

    function test_call_cosignFlag_requiresCosign() public {
        vm.expectRevert(AccuardModule.CosignRequired.selector);
        exec(address(router), 0, abi.encodeCall(MockRouter.bigSwap, ()));
        execCosigned(address(router), 0, abi.encodeCall(MockRouter.bigSwap, ()));
        assertEq(router.pokes(), 1);
    }

    function test_reservedTokenSelectors_refusedEverywhere() public {
        vm.expectPartialRevert(AccuardModule.UnsupportedAssetCall.selector);
        exec(
            address(usdc),
            0,
            abi.encodeWithSignature("safeTransferFrom(address,address,uint256)", address(safe), attacker, 1)
        );
        vm.expectPartialRevert(AccuardModule.UnsupportedAssetCall.selector);
        exec(address(usdc), 0, abi.encodeWithSignature("transferAndCall(address,uint256,bytes)", attacker, 1, ""));
    }

    // ------------------------------------------------------------------ unreadable calldata

    function test_unreadable_shortSelector_reverts() public {
        vm.expectRevert(AccuardModule.UnreadableCalldata.selector);
        exec(address(usdc), 0, hex"a9059c");
    }

    function test_unreadable_extraBytes_reverts() public {
        vm.expectRevert(AccuardModule.UnreadableCalldata.selector);
        exec(address(usdc), 0, bytes.concat(transferData(alice, 1), hex"00"));
    }

    function test_unreadable_missingBytes_reverts() public {
        bytes memory data = transferData(alice, 1);
        assembly ("memory-safe") {
            mstore(data, 67)
        }
        vm.expectRevert(AccuardModule.UnreadableCalldata.selector);
        exec(address(usdc), 0, data);
    }

    function test_unreadable_dirtyAddressPadding_reverts() public {
        bytes memory data =
            abi.encodePacked(bytes4(0xa9059cbb), bytes32(uint256(uint160(alice)) | (1 << 200)), uint256(1));
        vm.expectRevert(AccuardModule.DirtyAddress.selector);
        exec(address(usdc), 0, data);
    }

    // ------------------------------------------------------------------ forbidden targets, delegatecall

    /// Attack: the agent calls the Safe to add itself as owner or enable another module.
    function test_attack_callSafeItself_reverts() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ForbiddenTarget.selector, address(safe)));
        exec(address(safe), 0, abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", agent, 1));
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ForbiddenTarget.selector, address(safe)));
        exec(address(safe), 1 ether, "");
    }

    /// Attack: the agent routes a config change through the Safe to the module.
    function test_attack_selfCallToChangeConfig_reverts() public {
        bytes memory data = abi.encodeCall(AccuardModule.setAllowlisted, (attacker, true));
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.ForbiddenTarget.selector, address(module)));
        exec(address(module), 0, data);
        // and directly
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.setAllowlisted(attacker, true);
    }

    /// Delegatecall: the module has no operation parameter and always passes CALL (0). Checked on the Safe's
    /// own SafeModuleTransaction event.
    function test_onlyCallOperation_neverDelegatecall() public {
        bytes memory data = transferData(alice, 1e6);
        vm.expectEmit(address(safe));
        emit SafeModuleTransaction(address(module), address(usdc), 0, data, Enum.Operation.Call);
        exec(address(usdc), 0, data);
    }

    event SafeModuleTransaction(address module, address to, uint256 value, bytes data, Enum.Operation operation);

    function test_onlyAgent() public {
        vm.prank(attacker);
        vm.expectRevert(AccuardModule.NotAgent.selector);
        module.execute(alice, 1, "", 0, deadline(), "");
    }

    function test_agentDisabled_byTightening() public {
        asSafe(abi.encodeCall(AccuardModule.setAgent, (address(0))));
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotAgent.selector);
        module.execute(alice, 1, "", 0, deadline(), "");
    }

    /// The Safe can always remove the module; nothing the module does can stop that.
    function test_safeCanDisableModule() public {
        safeExec(
            address(safe), 0, abi.encodeWithSignature("disableModule(address,address)", address(0x1), address(module))
        );
        vm.expectRevert(bytes("GS104")); // Safe: method only callable by an enabled module
        exec(alice, 0.1 ether, "");
    }

    // ------------------------------------------------------------------ nonce and deadline

    /// Attack: replay a used nonce.
    function test_attack_replayNonce_reverts() public {
        vm.prank(agent);
        module.execute(alice, 0.1 ether, "", 0, deadline(), "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.BadNonce.selector, 1, 0));
        module.execute(alice, 0.1 ether, "", 0, deadline(), "");
    }

    /// Attack: an expired deadline.
    function test_attack_expiredDeadline_reverts() public {
        uint256 d = block.timestamp - 1;
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.DeadlineExpired.selector, d));
        module.execute(alice, 0.1 ether, "", 0, d, "");
    }

    function test_bumpNonce_onlySafe() public {
        vm.prank(agent);
        vm.expectRevert(AccuardModule.NotSafe.selector);
        module.bumpNonce();
        asSafe(abi.encodeCall(AccuardModule.bumpNonce, ()));
        assertEq(module.nonce(), 1);
    }

    function test_selectorConstants() public pure {
        assertEq(bytes4(keccak256("transfer(address,uint256)")), bytes4(0xa9059cbb));
        assertEq(bytes4(keccak256("approve(address,address,uint160,uint48)")), IAllowanceTransfer.approve.selector);
    }
}

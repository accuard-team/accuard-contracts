// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";

/// @notice The rolling 24-hour cap.
contract WindowTest is Base {
    /// Attack: spend the cap just before a UTC midnight, then again just after. A calendar-day cap (reset at
    /// block.timestamp / 1 days) would allow twice the cap in two seconds. The rolling window does not.
    function test_attack_dayBoundaryDoubleSpend_blocked() public {
        uint256 midnight = (vm.getBlockTimestamp() / 1 days + 1) * 1 days;
        vm.warp(midnight - 1);
        exec(address(usdc), 0, transferData(alice, 500e6));
        exec(address(usdc), 0, transferData(alice, 500e6));
        exec(address(usdc), 0, transferData(alice, 500e6));
        exec(address(usdc), 0, transferData(alice, 500e6));
        exec(address(usdc), 0, transferData(alice, 500e6));
        exec(address(usdc), 0, transferData(alice, 500e6));
        assertEq(module.spentInWindow(address(usdc)), 3_000e6);

        vm.warp(midnight + 1);
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 1e6));
    }

    function test_windowExpiresAfter24hPlusOneSecond() public {
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 i; i < 6; ++i) {
            exec(address(usdc), 0, transferData(alice, 500e6));
        }
        vm.warp(t0 + 24 hours); // still inside: the window is closed at both ends
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 1e6));

        vm.warp(t0 + 24 hours + 1);
        exec(address(usdc), 0, transferData(alice, 500e6));
        assertEq(module.spentInWindow(address(usdc)), 500e6);
    }

    function test_windowSlides_partialExpiry() public {
        uint256 t0 = vm.getBlockTimestamp();
        exec(address(usdc), 0, transferData(alice, 500e6)); // t0
        vm.warp(t0 + 12 hours);
        for (uint256 i; i < 5; ++i) {
            exec(address(usdc), 0, transferData(alice, 500e6)); // t0 + 12h
        }
        vm.warp(t0 + 24 hours + 1); // the first 500 has left the window, the rest has not
        assertEq(module.spentInWindow(address(usdc)), 2_500e6);
        exec(address(usdc), 0, transferData(alice, 500e6));
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 1));
    }

    function test_approvalsAndTransfersShareTheCap() public {
        execCosigned(address(usdc), 0, approveData(address(router), 1_000e6 - 1));
        execCosigned(address(usdc), 0, transferData(alice, 1_000e6));
        execCosigned(address(usdc), 0, approveData(address(router), 1_000e6));
        vm.expectPartialRevert(AccuardModule.DailyCapExceeded.selector);
        exec(address(usdc), 0, transferData(alice, 2));
    }

    /// More expired records than one call prunes: the leftover is still counted (reads high, never low),
    /// and `prune` clears it.
    function test_pruneBound_readsHighUntilPruned() public {
        uint256 t0 = vm.getBlockTimestamp();
        for (uint256 i; i < 40; ++i) {
            exec(address(usdc), 0, transferData(alice, 1e6));
        }
        vm.warp(t0 + 25 hours);
        // 32 of 40 expired records are skipped by the view; 8e6 still counted.
        assertEq(module.spentInWindow(address(usdc)), 8e6);
        module.prune(address(usdc), 100);
        assertEq(module.spentInWindow(address(usdc)), 0);
    }

    function testFuzz_maxPerTx(uint256 amount) public {
        amount = bound(amount, 0, 10_000e6);
        if (amount > 1_000e6) {
            vm.expectPartialRevert(AccuardModule.MaxPerTxExceeded.selector);
            execCosigned(address(usdc), 0, transferData(alice, amount));
        } else {
            execCosigned(address(usdc), 0, transferData(alice, amount));
            assertEq(usdc.balanceOf(alice), amount);
        }
    }

    /// Any sequence of spends at any times: the sum over the trailing 24 hours never passes the cap.
    function testFuzz_rollingCap(uint256[12] memory amounts, uint256[12] memory gaps) public {
        uint256[] memory at = new uint256[](12);
        uint256[] memory amt = new uint256[](12);
        uint256 n;
        for (uint256 i; i < 12; ++i) {
            vm.warp(vm.getBlockTimestamp() + bound(gaps[i], 0, 30 hours));
            uint256 a = bound(amounts[i], 1, 1_000e6);
            uint256 nonce = currentNonce();
            uint256 d = deadline();
            bytes memory data = transferData(alice, a);
            bytes memory sig = cosign(address(usdc), 0, data, nonce, d);
            vm.prank(agent);
            try module.execute(address(usdc), 0, data, nonce, d, sig) {
                at[n] = vm.getBlockTimestamp();
                amt[n] = a;
                ++n;
            } catch {}
        }
        for (uint256 i; i < n; ++i) {
            uint256 sum;
            for (uint256 j; j <= i; ++j) {
                if (at[i] - at[j] <= 24 hours) sum += amt[j];
            }
            assertLe(sum, 3_000e6);
        }
    }

    function testFuzz_cautiousHalvesLimits(uint256 amount) public {
        amount = bound(amount, 1, 1_000e6);
        vm.prank(guardian);
        module.raiseLockdown(AccuardModule.Level.Cautious);
        if (amount > 500e6) {
            vm.expectPartialRevert(AccuardModule.MaxPerTxExceeded.selector);
            execCosigned(address(usdc), 0, transferData(alice, amount));
        } else {
            execCosigned(address(usdc), 0, transferData(alice, amount));
        }
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "../utils/Base.t.sol";

/// @notice Runs the full setup (real Safe, Permit2, module) on a fork of Robinhood Chain Testnet and makes
///         one native and one ERC-20 payment through the module. Skipped unless ACCUARD_FORK_TEST=1.
///         The fork runs locally in Foundry's EVM: it proves the contracts work against the testnet's state,
///         not that the live chain supports every opcode (see README, Deployment notes).
///
///         ACCUARD_FORK_TEST=1 forge test --mc RobinhoodTestnetForkTest -vv
contract RobinhoodTestnetForkTest is Base {
    string internal constant RPC = "https://rpc.testnet.chain.robinhood.com";
    bool internal enabled;

    function setUp() public override {
        enabled = vm.envOr("ACCUARD_FORK_TEST", false);
        if (!enabled) return;
        vm.createSelectFork(vm.envOr("ROBINHOOD_TESTNET_RPC", RPC));
        super.setUp();
    }

    function test_fork_paymentsThroughModule() public {
        if (!enabled) vm.skip(true);
        assertEq(block.chainid, 46630);
        exec(alice, 0.1 ether, "");
        exec(address(usdc), 0, transferData(alice, 10e6));
        assertEq(usdc.balanceOf(alice), 10e6);
    }
}

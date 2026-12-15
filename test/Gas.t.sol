// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {DrawletModule} from "../src/DrawletModule.sol";
import {MockRouter} from "./mocks/Mocks.sol";
import {IAllowanceTransfer} from "permit2/src/interfaces/IAllowanceTransfer.sol";

/// @notice Gas for each execute path, written to snapshots/GasTest.json by `forge test --mc GasTest`.
///         Each number is the whole external call to the module, including the Safe's
///         execTransactionFromModule and the token or Permit2 call. setUp makes one earlier spend of each
///         asset, so the module is past its first-ever write; storage is still cold at the start of each
///         test, as in a real transaction. Not included: the 21,000 base transaction cost and calldata.
contract GasTest is Base {
    bytes internal pqKey = hex"5eed00000000000000000000000000000000000000000000000000000000beef";

    function setUp() public override {
        super.setUp();
        exec(alice, 0.01 ether, "");
        exec(address(usdc), 0, transferData(alice, 1e6));
    }

    function _run(string memory name, address to, uint256 value, bytes memory data, bytes memory sig) internal {
        uint256 n = currentNonce();
        uint256 d = deadline();
        vm.prank(agent);
        module.execute(to, value, data, n, d, sig);
        vm.snapshotGasLastCall(name);
    }

    function _cosig(address to, uint256 value, bytes memory data, bool hybrid) internal view returns (bytes memory) {
        return envelope(
            digestFor(to, value, data, currentNonce(), deadline(), block.chainid),
            firewallKey,
            hybrid ? pqKey : bytes("")
        );
    }

    function test_gas_native() public {
        _run("execute: native transfer", alice, 0.1 ether, "", "");
    }

    function test_gas_erc20Transfer() public {
        _run("execute: ERC-20 transfer", address(usdc), 0, transferData(alice, 100e6), "");
    }

    function test_gas_erc20TransferCosigned() public {
        bytes memory data = transferData(alice, 900e6);
        _run("execute: ERC-20 transfer, ECDSA co-sign", address(usdc), 0, data, _cosig(address(usdc), 0, data, false));
    }

    function test_gas_erc20TransferHybrid() public {
        asSafe(abi.encodeCall(DrawletModule.setPqVerifier, (pq, pqKey)));
        bytes memory data = transferData(alice, 900e6);
        _run(
            "execute: ERC-20 transfer, ECDSA + mock PQ co-sign",
            address(usdc),
            0,
            data,
            _cosig(address(usdc), 0, data, true)
        );
    }

    function test_gas_approve() public {
        _run("execute: ERC-20 approve", address(usdc), 0, approveData(address(router), 100e6), "");
    }

    function test_gas_permit2Approve() public {
        bytes memory data = abi.encodeWithSelector(
            IAllowanceTransfer.approve.selector, address(usdc), address(router), uint160(100e6), uint48(2 ** 40)
        );
        _run("execute: Permit2 approve", permit2, 0, data, "");
    }

    function test_gas_contractCall() public {
        _run("execute: permitted contract call", address(router), 0, abi.encodeCall(MockRouter.poke, ()), "");
    }

    function test_gas_queueAndExecuteQueued() public {
        bytes memory data = transferData(bob, 300e6);
        _run("execute: queue first payment", address(usdc), 0, data, "");
        vm.warp(vm.getBlockTimestamp() + 1 days);
        vm.prank(agent);
        module.executeQueued(1, address(usdc), 0, data);
        vm.snapshotGasLastCall("executeQueued");
    }

    function test_gas_unlistedFirstSmallPayment() public {
        _run("execute: first payment to unlisted address", address(usdc), 0, transferData(bob, 50e6), "");
    }
}

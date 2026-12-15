// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployTestnet} from "../script/DeployTestnet.s.sol";

contract DeployScriptTest is Test {
    function test_refusesMainnet() public {
        DeployTestnet s = new DeployTestnet();
        vm.chainId(4663);
        vm.expectRevert(abi.encodeWithSelector(DeployTestnet.WrongChain.selector, 4663));
        s.run();
    }

    function test_refusesLocalChain() public {
        DeployTestnet s = new DeployTestnet();
        vm.expectRevert(abi.encodeWithSelector(DeployTestnet.WrongChain.selector, block.chainid));
        s.run();
    }

    function test_runsOnTestnetChainId() public {
        DeployTestnet s = new DeployTestnet();
        vm.chainId(46630);
        s.run();
    }
}

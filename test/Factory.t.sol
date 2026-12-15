// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {DrawletModule} from "../src/DrawletModule.sol";
import {DrawletModuleFactory} from "../src/DrawletModuleFactory.sol";

contract FactoryTest is Base {
    function test_cloneIsBoundToCallingSafe() public view {
        assertEq(module.safe(), address(safe));
        assertEq(module.FACTORY(), address(moduleFactory));
        assertTrue(module.isAllowlisted(alice));
        assertEq(module.tokenPolicy(address(usdc)).dailyCap, 3_000e6);
    }

    function test_reinitialize_reverts() public {
        DrawletModule.InitParams memory p = defaultParams();
        vm.prank(address(moduleFactory));
        vm.expectRevert(DrawletModule.AlreadyInitialized.selector);
        module.initialize(attacker, p);
    }

    function test_initializeNotFromFactory_reverts() public {
        DrawletModule.InitParams memory p = defaultParams();
        vm.prank(attacker);
        vm.expectRevert(DrawletModule.NotFactory.selector);
        module.initialize(attacker, p);
    }

    function test_implementationUnusable() public {
        DrawletModule impl = moduleFactory.implementation();
        DrawletModule.InitParams memory p = defaultParams();
        vm.prank(address(moduleFactory));
        vm.expectRevert(DrawletModule.AlreadyInitialized.selector);
        impl.initialize(attacker, p);
    }

    /// Someone else deploying "for" a Safe only creates a module bound to themselves.
    function test_strangerDeploy_boundToStranger() public {
        vm.prank(attacker);
        DrawletModule m = moduleFactory.deployModule(defaultParams(), 0);
        assertEq(m.safe(), attacker);
        assertTrue(address(m) != address(module));
    }

    function test_badInitParams_revert() public {
        DrawletModule.InitParams memory p = defaultParams();
        p.loosenDelay = 0;
        vm.expectRevert(DrawletModule.InvalidConfig.selector);
        moduleFactory.deployModule(p, bytes32(uint256(1)));

        p = defaultParams();
        p.calls[0].selector = 0x095ea7b3; // approve: must go through the decoded path
        vm.expectRevert(abi.encodeWithSelector(DrawletModule.ReservedSelector.selector, bytes4(0x095ea7b3)));
        moduleFactory.deployModule(p, bytes32(uint256(2)));

        p = defaultParams();
        p.policies[1].maxPerTx = p.policies[1].dailyCap + 1;
        vm.expectRevert(DrawletModule.InvalidConfig.selector);
        moduleFactory.deployModule(p, bytes32(uint256(3)));
    }

    function test_predictMatches() public {
        bytes32 salt = keccak256("x");
        address predicted = moduleFactory.predictModule(address(this), salt);
        DrawletModule m = moduleFactory.deployModule(defaultParams(), salt);
        assertEq(address(m), predicted);
    }
}

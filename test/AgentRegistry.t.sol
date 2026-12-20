// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AccuardAgentRegistry} from "../src/AccuardAgentRegistry.sol";
import {DeployAgentRegistry} from "../script/DeployAgentRegistry.s.sol";
import {MockERC20} from "./mocks/Mocks.sol";

/// @notice The holder-gated agent registry: who may list, when a listing counts, and what the
///         registry can never do.
contract AgentRegistryTest is Test {
    uint256 internal constant MIN = 10_000e18;

    MockERC20 internal acrd;
    AccuardAgentRegistry internal registry;

    address internal holder = makeAddr("holder");
    address internal other = makeAddr("other");
    address internal stranger = makeAddr("stranger");
    address internal agentA = makeAddr("agentA");
    address internal agentB = makeAddr("agentB");

    event AgentListed(address indexed owner, address indexed agent, string uri);
    event AgentUpdated(address indexed owner, address indexed agent, string uri);
    event AgentUnlisted(address indexed owner, address indexed agent);

    function setUp() public {
        acrd = new MockERC20("Accuard", "ACRD", 18);
        registry = new AccuardAgentRegistry(address(acrd), MIN);
        acrd.mint(holder, MIN);
        acrd.mint(other, 50_000e18);
        vm.warp(1_800_000_000);
    }

    function test_constructor_fixesTokenAndMinimum() public view {
        assertEq(address(registry.token()), address(acrd));
        assertEq(registry.minBalance(), MIN);
    }

    function test_constructor_refusesNonContractAndZeroMinimum() public {
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.NotAToken.selector, stranger));
        new AccuardAgentRegistry(stranger, MIN);
        vm.expectRevert(AccuardAgentRegistry.ZeroMinimum.selector);
        new AccuardAgentRegistry(address(acrd), 0);
    }

    function test_list_byHolder() public {
        vm.expectEmit(true, true, false, true);
        emit AgentListed(holder, agentA, "https://example.test/a");
        vm.prank(holder);
        registry.list(agentA, "https://example.test/a");

        assertTrue(registry.isListed(holder, agentA));
        (uint64 listedAt, uint64 updatedAt, string memory uri) = registry.listing(holder, agentA);
        assertEq(listedAt, 1_800_000_000);
        assertEq(updatedAt, 1_800_000_000);
        assertEq(uri, "https://example.test/a");
        address[] memory agents = registry.agentsOf(holder);
        assertEq(agents.length, 1);
        assertEq(agents[0], agentA);
    }

    function test_list_oneTokenShort_reverts() public {
        vm.prank(holder);
        acrd.transfer(stranger, 1);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.HoldsTooLittle.selector, MIN - 1, MIN));
        registry.list(agentA, "");
    }

    function test_list_byStranger_reverts() public {
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.HoldsTooLittle.selector, 0, MIN));
        registry.list(agentA, "");
    }

    function test_list_zeroAgentTwiceOrLongUri_reverts() public {
        vm.startPrank(holder);
        vm.expectRevert(AccuardAgentRegistry.ZeroAgent.selector);
        registry.list(address(0), "");

        registry.list(agentA, "");
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.AlreadyListed.selector, agentA));
        registry.list(agentA, "");

        string memory long = string(new bytes(257));
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.UriTooLong.selector, 257));
        registry.list(agentB, long);
        registry.list(agentB, string(new bytes(256)));
        vm.stopPrank();
    }

    function test_list_sixthAgent_reverts_andUnlistFreesAPlace() public {
        vm.startPrank(holder);
        for (uint160 i = 1; i <= 5; ++i) {
            registry.list(address(i), "");
        }
        vm.expectRevert(AccuardAgentRegistry.TooManyAgents.selector);
        registry.list(address(6), "");

        registry.unlist(address(2));
        registry.list(address(6), "");
        vm.stopPrank();

        address[] memory agents = registry.agentsOf(holder);
        assertEq(agents.length, 5);
        for (uint256 i = 0; i < agents.length; ++i) {
            assertTrue(agents[i] != address(2));
            assertTrue(registry.isListed(holder, agents[i]));
        }
        assertFalse(registry.isListed(holder, address(2)));
    }

    /// A listing lapses the moment its owner holds too little, and returns when they hold enough.
    function test_isListed_followsTheBalance() public {
        vm.prank(holder);
        registry.list(agentA, "a");
        assertTrue(registry.isListed(holder, agentA));

        vm.prank(holder);
        acrd.transfer(stranger, 1);
        assertFalse(registry.holds(holder));
        assertFalse(registry.isListed(holder, agentA));
        // What was written is still readable; it just does not count.
        (uint64 listedAt,, string memory uri) = registry.listing(holder, agentA);
        assertEq(listedAt, 1_800_000_000);
        assertEq(uri, "a");

        vm.prank(stranger);
        acrd.transfer(holder, 1);
        assertTrue(registry.isListed(holder, agentA));
    }

    /// Attack: borrow the tokens for one transaction, list, and give them back.
    function test_attack_borrowedBalance_doesNotStayListed() public {
        vm.prank(other);
        acrd.transfer(stranger, MIN);
        vm.startPrank(stranger);
        registry.list(agentA, "borrowed");
        acrd.transfer(other, MIN);
        vm.stopPrank();
        assertFalse(registry.isListed(stranger, agentA));
    }

    /// Attack: list an agent that belongs to someone else. It takes nothing from the real owner.
    function test_attack_listingAnotherOwnersAgent_doesNotBlockThem() public {
        vm.prank(other);
        registry.list(agentA, "not mine");
        vm.prank(holder);
        registry.list(agentA, "mine");
        assertTrue(registry.isListed(holder, agentA));
        (,, string memory uri) = registry.listing(holder, agentA);
        assertEq(uri, "mine");

        // Neither owner can change or remove the other's listing.
        vm.prank(other);
        registry.unlist(agentA);
        assertTrue(registry.isListed(holder, agentA));
        vm.prank(other);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.NotListed.selector, agentA));
        registry.update(agentA, "x");
    }

    function test_update_needsListingAndBalance() public {
        vm.startPrank(holder);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.NotListed.selector, agentA));
        registry.update(agentA, "x");

        registry.list(agentA, "one");
        vm.warp(block.timestamp + 100);
        vm.expectEmit(true, true, false, true);
        emit AgentUpdated(holder, agentA, "two");
        registry.update(agentA, "two");
        (uint64 listedAt, uint64 updatedAt, string memory uri) = registry.listing(holder, agentA);
        assertEq(listedAt, 1_800_000_000);
        assertEq(updatedAt, 1_800_000_100);
        assertEq(uri, "two");

        acrd.transfer(stranger, 1);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.HoldsTooLittle.selector, MIN - 1, MIN));
        registry.update(agentA, "three");
        vm.stopPrank();
    }

    /// Leaving is always allowed, even with nothing held.
    function test_unlist_withoutBalance() public {
        vm.startPrank(holder);
        registry.list(agentA, "a");
        acrd.transfer(stranger, MIN);
        vm.expectEmit(true, true, false, false);
        emit AgentUnlisted(holder, agentA);
        registry.unlist(agentA);
        vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.NotListed.selector, agentA));
        registry.unlist(agentA);
        vm.stopPrank();
        assertEq(registry.agentsOf(holder).length, 0);
        (uint64 listedAt,,) = registry.listing(holder, agentA);
        assertEq(listedAt, 0);
    }

    /// Listing moves no tokens and needs no approval: the registry never holds anything.
    function test_registryNeverHoldsTokens() public {
        vm.prank(holder);
        registry.list(agentA, "a");
        assertEq(acrd.balanceOf(holder), MIN);
        assertEq(acrd.balanceOf(address(registry)), 0);
        assertEq(acrd.allowance(holder, address(registry)), 0);
    }

    function testFuzz_holds_isExactlyTheMinimum(uint256 balance) public {
        balance = bound(balance, 0, 1_000_000_000e18);
        acrd.mint(stranger, balance);
        assertEq(registry.holds(stranger), balance >= MIN);
        vm.prank(stranger);
        if (balance < MIN) {
            vm.expectRevert(abi.encodeWithSelector(AccuardAgentRegistry.HoldsTooLittle.selector, balance, MIN));
        }
        registry.list(agentA, "");
        assertEq(registry.isListed(stranger, agentA), balance >= MIN);
    }

    function test_deployScript_refusesEveryChainButMainnet() public {
        DeployAgentRegistry s = new DeployAgentRegistry();
        vm.expectRevert(abi.encodeWithSelector(DeployAgentRegistry.WrongChain.selector, block.chainid));
        s.run();
        vm.chainId(46630);
        vm.expectRevert(abi.encodeWithSelector(DeployAgentRegistry.WrongChain.selector, 46630));
        s.run();
    }

    /// On the right chain id but without the real token at its address, the script still refuses.
    function test_deployScript_refusesWithoutTheToken() public {
        DeployAgentRegistry s = new DeployAgentRegistry();
        vm.chainId(4663);
        vm.expectRevert(DeployAgentRegistry.WrongToken.selector);
        s.run();
    }

    function test_deployScript_deploysAgainstAcrd() public {
        address token = 0x11a467d7e1a7d101aD25e42ca92239DC1878d01a;
        vm.etch(token, address(acrd).code);
        // The mock keeps its name and symbol in storage: copy the slots the etched code reads.
        for (uint256 slot = 0; slot < 8; ++slot) {
            vm.store(token, bytes32(slot), vm.load(address(acrd), bytes32(slot)));
        }
        vm.chainId(4663);
        AccuardAgentRegistry deployed = new DeployAgentRegistry().run();
        assertEq(address(deployed.token()), token);
        assertEq(deployed.minBalance(), 10_000e18);
    }
}

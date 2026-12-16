// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Base} from "../utils/Base.t.sol";
import {AccuardModule} from "../../src/AccuardModule.sol";
import {MockERC20} from "../mocks/Mocks.sol";

/// @dev Plays a hostile agent that also holds the firewall's co-signing key (the worst case): random amounts,
///      random recipients, approvals and transfers, random time jumps, lockdown changes.
contract AgentHandler is Test {
    AccuardModule internal module;
    MockERC20 internal usdc;
    address internal agent;
    uint256 internal firewallKey;
    address internal safe;
    address internal alice;
    address internal router;

    uint256[] public spendAt;
    uint256[] public spendAmount;
    uint256 public outflowFromSafe; // tokens that actually left the Safe (balance drop)

    constructor(
        AccuardModule module_,
        MockERC20 usdc_,
        address agent_,
        uint256 firewallKey_,
        address alice_,
        address router_
    ) {
        module = module_;
        usdc = usdc_;
        agent = agent_;
        firewallKey = firewallKey_;
        safe = module_.safe();
        alice = alice_;
        router = router_;
    }

    function spendCount() external view returns (uint256) {
        return spendAt.length;
    }

    function warp(uint256 seconds_) external {
        vm.warp(vm.getBlockTimestamp() + bound(seconds_, 0, 30 hours));
        vm.prank(module.firewall());
        module.heartbeat();
    }

    struct Queued {
        uint256 id;
        bytes data;
        uint256 amount;
    }

    Queued[] internal queued;

    function transfer(uint256 amount, uint256 who) external {
        address to = who % 3 == 0 ? alice : address(uint160(bound(who, 0x10000, 0x20000)));
        amount = bound(amount, 0, 2_000e6);
        _try(address(usdc), abi.encodeWithSignature("transfer(address,uint256)", to, amount), amount);
    }

    function approve(uint256 amount) external {
        amount = bound(amount, 0, 2_000e6);
        _try(address(usdc), abi.encodeWithSignature("approve(address,uint256)", router, amount), amount);
    }

    function executeQueued(uint256 index) external {
        if (queued.length == 0) return;
        Queued memory q = queued[bound(index, 0, queued.length - 1)];
        uint256 before = usdc.balanceOf(safe);
        vm.prank(agent);
        try module.executeQueued(q.id, address(usdc), 0, q.data) {
            _recordSpend(q.amount, before);
        } catch {}
    }

    function pullViaRouter(uint256 amount) external {
        uint256 allowance = usdc.allowance(safe, router);
        amount = bound(amount, 0, allowance);
        uint256 before = usdc.balanceOf(safe);
        vm.prank(router);
        usdc.transferFrom(safe, router, amount);
        outflowFromSafe += before - usdc.balanceOf(safe);
    }

    function cautious() external {
        if (module.level() == AccuardModule.Level.Normal) {
            vm.prank(module.guardian());
            module.raiseLockdown(AccuardModule.Level.Cautious);
        }
    }

    function _try(address to, bytes memory data, uint256 amount) internal {
        uint256 n = module.nonce();
        uint256 d = vm.getBlockTimestamp() + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(firewallKey, module.cosignDigest(to, 0, data, n, d));
        bytes memory sig = abi.encode(uint16(1), abi.encodePacked(r, s, v), uint16(0), bytes(""));
        uint256 before = usdc.balanceOf(safe);
        vm.prank(agent);
        try module.execute(to, 0, data, n, d, sig) returns (uint256 queueId) {
            if (queueId == 0) _recordSpend(amount, before);
            else queued.push(Queued(queueId, data, amount));
        } catch {}
    }

    function _recordSpend(uint256 amount, uint256 balanceBefore) internal {
        spendAt.push(vm.getBlockTimestamp());
        spendAmount.push(amount);
        outflowFromSafe += balanceBefore - usdc.balanceOf(safe);
    }
}

/// @notice "The agent can never move more than the cap within any 24-hour window", checked against what the
///         module recorded, and "tokens leaving the Safe never exceed what the module let through".
contract WindowInvariantTest is Base {
    AgentHandler internal handler;

    function setUp() public override {
        super.setUp();
        handler = new AgentHandler(module, usdc, agent, firewallKey, alice, address(router));
        targetContract(address(handler));
    }

    /// Guards against a vacuous invariant: the handler's spend path really moves funds and records them.
    function test_handlerRecordsSpends() public {
        handler.transfer(100e6, 0); // to alice
        handler.approve(200e6);
        handler.pullViaRouter(200e6);
        assertEq(handler.spendCount(), 2);
        assertEq(handler.outflowFromSafe(), 300e6);
    }

    /// Sum of recorded spends (transfers and approvals) in any closed 24h interval <= dailyCap.
    function invariant_neverMoreThanCapIn24h() public view {
        uint256 n = handler.spendCount();
        for (uint256 i; i < n; ++i) {
            uint256 ti = handler.spendAt(i);
            uint256 sum;
            for (uint256 j; j <= i; ++j) {
                if (ti - handler.spendAt(j) <= 24 hours) sum += handler.spendAmount(j);
            }
            assertLe(sum, 3_000e6, "more than the cap inside 24h");
        }
    }

    /// Everything that left the Safe went through a capped transfer or a capped approval.
    function invariant_outflowBoundedByRecorded() public view {
        uint256 n = handler.spendCount();
        uint256 total;
        for (uint256 i; i < n; ++i) {
            total += handler.spendAmount(i);
        }
        assertLe(handler.outflowFromSafe(), total);
        assertEq(1_000_000e6 - usdc.balanceOf(address(safe)), handler.outflowFromSafe());
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Safe} from "@safe-global/safe-smart-account/Safe.sol";
import {SafeL2} from "@safe-global/safe-smart-account/SafeL2.sol";
import {SafeProxyFactory} from "@safe-global/safe-smart-account/proxies/SafeProxyFactory.sol";
import {Enum} from "@safe-global/safe-smart-account/libraries/Enum.sol";

import {AccuardModule} from "../../src/AccuardModule.sol";
import {AccuardModuleFactory} from "../../src/AccuardModuleFactory.sol";
import {ECDSAVerifier} from "../../src/verifiers/ECDSAVerifier.sol";
import {MockERC20, MockRouter, MockPQVerifier} from "../mocks/Mocks.sol";

/// @dev Deploys real Safe v1.5.0 contracts (SafeL2 singleton + SafeProxyFactory), a 1-of-1 Safe owned by a
///      human key, real Permit2, and a AccuardModule clone enabled on the Safe through owner transactions.
abstract contract Base is Test {
    address internal owner;
    uint256 internal ownerKey;
    address internal agent;
    address internal firewall;
    uint256 internal firewallKey;
    address internal guardian = makeAddr("guardian");
    address internal alice = makeAddr("alice"); // allowlisted recipient
    address internal bob = makeAddr("bob"); // unlisted recipient
    address internal attacker = makeAddr("attacker");

    Safe internal safe;
    AccuardModuleFactory internal moduleFactory;
    AccuardModule internal module;
    ECDSAVerifier internal ecdsa;
    MockPQVerifier internal pq;
    MockERC20 internal usdc;
    MockERC20 internal weth;
    MockRouter internal router;
    address internal permit2;

    uint256 internal constant START = 1_800_000_000; // a fixed, realistic timestamp

    function setUp() public virtual {
        vm.warp(START);
        (owner, ownerKey) = makeAddrAndKey("owner");
        agent = makeAddr("agent");
        (firewall, firewallKey) = makeAddrAndKey("firewall");

        SafeL2 singleton = new SafeL2();
        SafeProxyFactory proxyFactory = new SafeProxyFactory();
        address[] memory owners = new address[](1);
        owners[0] = owner;
        bytes memory init = abi.encodeCall(
            Safe.setup, (owners, 1, address(0), bytes(""), address(0), address(0), 0, payable(address(0)))
        );
        safe = Safe(payable(address(proxyFactory.createProxyWithNonce(address(singleton), init, 0))));

        moduleFactory = new AccuardModuleFactory();
        ecdsa = new ECDSAVerifier();
        pq = new MockPQVerifier();
        usdc = new MockERC20("USD Coin", "USDC", 6);
        weth = new MockERC20("Wrapped Ether", "WETH", 18);
        router = new MockRouter();
        permit2 = deployCode("Permit2.sol:Permit2");

        // The Safe deploys its own module, then enables it: two owner transactions.
        safeExec(address(moduleFactory), 0, abi.encodeCall(AccuardModuleFactory.deployModule, (defaultParams(), 0)));
        module = AccuardModule(moduleFactory.predictModule(address(safe), 0));
        safeExec(address(safe), 0, abi.encodeWithSignature("enableModule(address)", address(module)));
        assertTrue(safe.isModuleEnabled(address(module)));

        vm.deal(address(safe), 100 ether);
        usdc.mint(address(safe), 1_000_000e6);
        weth.mint(address(safe), 1_000 ether);
    }

    // ------------------------------------------------------------------ config

    function nativePolicy() internal pure returns (AccuardModule.TokenPolicy memory) {
        return AccuardModule.TokenPolicy({
            maxPerTx: 1 ether, dailyCap: 3 ether, cosignAbove: 0.5 ether, queueAbove: 0.1 ether
        });
    }

    function usdcPolicy() internal pure returns (AccuardModule.TokenPolicy memory) {
        return AccuardModule.TokenPolicy({maxPerTx: 1_000e6, dailyCap: 3_000e6, cosignAbove: 500e6, queueAbove: 100e6});
    }

    function defaultParams() internal view returns (AccuardModule.InitParams memory p) {
        p.agent = agent;
        p.guardian = guardian;
        p.firewall = firewall;
        p.permit2 = permit2;
        p.classicalVerifier = ecdsa;
        p.classicalKey = abi.encode(firewall);
        p.heartbeatTimeout = 1 days;
        p.loosenDelay = 2 days;
        p.queueDelay = 1 days;
        p.allowUnlistedRecipients = true;
        p.tokens = new address[](2);
        p.policies = new AccuardModule.TokenPolicy[](2);
        p.tokens[0] = address(0);
        p.policies[0] = nativePolicy();
        p.tokens[1] = address(usdc);
        p.policies[1] = usdcPolicy();
        p.allowlist = new address[](2);
        p.allowlist[0] = alice;
        p.allowlist[1] = address(router);
        p.calls = new AccuardModule.CallPermission[](2);
        p.calls[0] = AccuardModule.CallPermission(address(router), MockRouter.poke.selector, 5); // allowed, may carry value
        p.calls[1] = AccuardModule.CallPermission(address(router), MockRouter.bigSwap.selector, 3);
    }

    // ------------------------------------------------------------------ Safe owner actions

    /// @dev An owner transaction through the real Safe (pre-validated signature: msg.sender is the owner).
    function safeExec(address to, uint256 value, bytes memory data) internal {
        bytes memory sig = abi.encodePacked(uint256(uint160(owner)), bytes32(0), uint8(1));
        vm.prank(owner);
        bool ok = safe.execTransaction(to, value, data, Enum.Operation.Call, 0, 0, 0, address(0), payable(0), sig);
        assertTrue(ok, "safe tx failed");
    }

    /// @dev Calls a module config function as the Safe, so the module's own revert reason is visible.
    function asSafe(bytes memory data) internal {
        vm.prank(address(safe));
        (bool ok, bytes memory ret) = address(module).call(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    /// @dev Schedules a loosening as the Safe, waits out loosenDelay and applies it.
    function loosen(bytes memory call) internal {
        vm.prank(address(safe));
        module.scheduleChange(call);
        uint256 salt = module.changeCount();
        vm.warp(vm.getBlockTimestamp() + module.loosenDelay());
        vm.prank(address(safe));
        module.applyChange(call, salt);
    }

    // ------------------------------------------------------------------ agent actions

    function deadline() internal view returns (uint256) {
        return vm.getBlockTimestamp() + 1 hours;
    }

    /// @dev Read with vm.load, not a call, so a pending vm.expectRevert applies to `execute` itself.
    uint256 internal constant NONCE_SLOT = 5;

    function currentNonce() internal view returns (uint256) {
        return uint256(vm.load(address(module), bytes32(NONCE_SLOT)));
    }

    function exec(address to, uint256 value, bytes memory data) internal returns (uint256) {
        uint256 n = currentNonce();
        vm.prank(agent);
        return module.execute(to, value, data, n, deadline(), "");
    }

    function execCosigned(address to, uint256 value, bytes memory data) internal returns (uint256) {
        uint256 n = currentNonce();
        uint256 d = deadline();
        bytes memory cosig = cosign(to, value, data, n, d);
        vm.prank(agent);
        return module.execute(to, value, data, n, d, cosig);
    }

    function cosign(address to, uint256 value, bytes memory data, uint256 n, uint256 d)
        internal
        view
        returns (bytes memory)
    {
        return envelope(digestFor(to, value, data, n, d, block.chainid), firewallKey, "");
    }

    /// @dev The co-sign digest computed here, independently of the module (the module's own
    ///      cosignDigest is checked against this in CosignTest).
    function digestFor(address to, uint256 value, bytes memory data, uint256 n, uint256 d, uint256 chainId)
        internal
        view
        returns (bytes32)
    {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("AccuardModule"),
                keccak256("1"),
                chainId,
                address(module)
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256(
                    "Cosign(address safe,address to,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,uint256 chainId)"
                ),
                address(safe),
                to,
                value,
                keccak256(data),
                n,
                d,
                chainId
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function envelope(bytes32 digest, uint256 key, bytes memory pqKey) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        bytes memory pqSig =
            pqKey.length == 0 ? bytes("") : abi.encodePacked(keccak256(abi.encodePacked(pqKey, digest)));
        return abi.encode(uint16(1), abi.encodePacked(r, s, v), uint16(pqKey.length == 0 ? 0 : 2), pqSig);
    }

    function transferData(address to, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("transfer(address,uint256)", to, amount);
    }

    function approveData(address spender, uint256 amount) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("approve(address,uint256)", spender, amount);
    }
}

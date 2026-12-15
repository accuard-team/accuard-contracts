// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Base} from "./utils/Base.t.sol";
import {AccuardModule} from "../src/AccuardModule.sol";
import {ISignatureVerifier} from "../src/interfaces/ISignatureVerifier.sol";

/// @notice Firewall co-signature: threshold, EIP-712 binding, replay, deadline, chain, hybrid PQ.
contract CosignTest is Base {
    bytes internal pqKey = hex"5eed00000000000000000000000000000000000000000000000000000000beef";

    function test_digestMatchesModule() public view {
        bytes memory data = transferData(alice, 1);
        assertEq(
            module.cosignDigest(address(usdc), 0, data, 7, 123),
            digestFor(address(usdc), 0, data, 7, 123, block.chainid)
        );
    }

    function test_belowThreshold_noCosignNeeded() public {
        exec(address(usdc), 0, transferData(alice, 500e6)); // cosignAbove = 500e6, not above
    }

    function test_aboveThreshold_withoutCosign_reverts() public {
        vm.expectRevert(AccuardModule.CosignRequired.selector);
        exec(address(usdc), 0, transferData(alice, 500e6 + 1));
    }

    function test_aboveThreshold_withCosign_runs() public {
        execCosigned(address(usdc), 0, transferData(alice, 900e6));
        assertEq(usdc.balanceOf(alice), 900e6);
    }

    function test_wrongSigner_reverts() public {
        (, uint256 otherKey) = makeAddrAndKey("not-firewall");
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = envelope(digestFor(address(usdc), 0, data, 0, d, block.chainid), otherKey, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    /// The co-signature covers the calldata: signing one transfer does not authorise another.
    function test_cosignForDifferentCall_reverts() public {
        uint256 d = deadline();
        bytes memory signed = transferData(alice, 600e6);
        bytes memory sent = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, signed, 0, d);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, sent, 0, d, sig);
    }

    /// Attack: replay a co-signature under a new nonce.
    function test_attack_replayCosign_reverts() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, data, 0, d);
        vm.prank(agent);
        module.execute(address(usdc), 0, data, 0, d, sig);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 1, d, sig);
    }

    /// Attack: a co-signature made for another chain.
    function test_attack_wrongChainSignature_reverts() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = envelope(digestFor(address(usdc), 0, data, 0, d, 4663), firewallKey, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    /// The same signature does not work after a chain ID change (fork replay).
    function test_chainIdChange_invalidatesSignature() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, data, 0, d);
        vm.chainId(999);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_cosignedExpiredDeadline_reverts() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, data, 0, d);
        vm.warp(d + 1);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.DeadlineExpired.selector, d));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_bumpNonce_killsOutstandingCosign() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, data, 0, d);
        asSafe(abi.encodeCall(AccuardModule.bumpNonce, ()));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.BadNonce.selector, 1, 0));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_malleableHighS_rejected() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes32 digest = digestFor(address(usdc), 0, data, 0, d, block.chainid);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(firewallKey, digest);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(n - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory sig = abi.encode(uint16(1), abi.encodePacked(r, highS, flippedV), uint16(0), bytes(""));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_schemeMismatch_reverts() public {
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes32 digest = digestFor(address(usdc), 0, data, 0, d, block.chainid);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(firewallKey, digest);
        bytes memory sig = abi.encode(uint16(7), abi.encodePacked(r, s, v), uint16(0), bytes(""));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.SchemeMismatch.selector, 1, 7));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_noClassicalVerifier_deniesCosignedMoves() public {
        // Removing the classical verifier is a tightening: instant.
        asSafe(abi.encodeCall(AccuardModule.setClassicalVerifier, (ISignatureVerifier(address(0)), bytes(""))));
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = cosign(address(usdc), 0, data, 0, d);
        vm.prank(agent);
        vm.expectRevert(AccuardModule.CosignerNotConfigured.selector);
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    // ------------------------------------------------------------------ hybrid: classical + post-quantum

    function addPq() internal {
        // Adding a PQ verifier where there was none is a tightening: instant.
        asSafe(abi.encodeCall(AccuardModule.setPqVerifier, (pq, pqKey)));
        assertEq(module.pqVerifier().schemeId, 2);
    }

    function test_hybrid_bothValid_runs() public {
        addPq();
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = envelope(digestFor(address(usdc), 0, data, 0, d, block.chainid), firewallKey, pqKey);
        vm.prank(agent);
        module.execute(address(usdc), 0, data, 0, d, sig);
        assertEq(usdc.balanceOf(alice), 900e6);
    }

    function test_hybrid_classicalOnly_reverts() public {
        addPq();
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = envelope(digestFor(address(usdc), 0, data, 0, d, block.chainid), firewallKey, "");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.SchemeMismatch.selector, 2, 0));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_hybrid_badPqSignature_reverts() public {
        addPq();
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes32 digest = digestFor(address(usdc), 0, data, 0, d, block.chainid);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(firewallKey, digest);
        bytes memory sig = abi.encode(uint16(1), abi.encodePacked(r, s, v), uint16(2), abi.encodePacked(bytes32(0)));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, true));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_hybrid_pqValidButClassicalBad_reverts() public {
        addPq();
        (, uint256 otherKey) = makeAddrAndKey("not-firewall");
        uint256 d = deadline();
        bytes memory data = transferData(alice, 900e6);
        bytes memory sig = envelope(digestFor(address(usdc), 0, data, 0, d, block.chainid), otherKey, pqKey);
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(AccuardModule.InvalidCosignature.selector, false));
        module.execute(address(usdc), 0, data, 0, d, sig);
    }

    function test_removingPqVerifier_isLoosening() public {
        addPq();
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.LooseningMustBeScheduled.selector);
        module.setPqVerifier(ISignatureVerifier(address(0)), "");
        loosen(abi.encodeCall(AccuardModule.setPqVerifier, (ISignatureVerifier(address(0)), bytes(""))));
        assertEq(address(module.pqVerifier().verifier), address(0));
    }

    function test_replacingClassicalVerifier_isLoosening() public {
        vm.prank(address(safe));
        vm.expectRevert(AccuardModule.LooseningMustBeScheduled.selector);
        module.setClassicalVerifier(ecdsa, abi.encode(attacker));
    }
}

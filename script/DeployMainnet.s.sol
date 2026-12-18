// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {AccuardModuleFactory} from "../src/AccuardModuleFactory.sol";
import {ECDSAVerifier} from "../src/verifiers/ECDSAVerifier.sol";

/// @notice Deploys the shared Accuard contracts to Robinhood Chain mainnet (chain ID 4663) only.
///         Per-Safe modules are not deployed here: each Safe deploys its own through the factory.
///
///         forge script script/DeployMainnet.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com \
///             --account <keystore-name> --broadcast
///
///         Without --broadcast this is a dry run. The script writes no address files; record the logged
///         addresses yourself. It refuses every chain except 4663. The contracts are not audited.
contract DeployMainnet is Script {
    uint256 internal constant ROBINHOOD_MAINNET = 4663;

    error WrongChain(uint256 chainId);

    function run() external {
        if (block.chainid != ROBINHOOD_MAINNET) revert WrongChain(block.chainid);

        vm.startBroadcast();
        AccuardModuleFactory factory = new AccuardModuleFactory();
        ECDSAVerifier ecdsa = new ECDSAVerifier();
        // The ERC-7710 contracts are built with solc 0.8.23, so they are deployed from their artifacts.
        address registry = deployCode("LockdownRegistry.sol:LockdownRegistry");
        address lockdownEnforcer = deployCode("AccuardLockdownEnforcer.sol:AccuardLockdownEnforcer");
        address cosignEnforcer = deployCode("AccuardCosignEnforcer.sol:AccuardCosignEnforcer");
        vm.stopBroadcast();

        console.log("AccuardModuleFactory    ", address(factory));
        console.log("AccuardModule (impl)    ", address(factory.implementation()));
        console.log("ECDSAVerifier           ", address(ecdsa));
        console.log("LockdownRegistry        ", registry);
        console.log("AccuardLockdownEnforcer ", lockdownEnforcer);
        console.log("AccuardCosignEnforcer   ", cosignEnforcer);
    }
}

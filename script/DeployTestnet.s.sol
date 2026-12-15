// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {DrawletModuleFactory} from "../src/DrawletModuleFactory.sol";
import {ECDSAVerifier} from "../src/verifiers/ECDSAVerifier.sol";

/// @notice Deploys the shared Drawlet contracts to Robinhood Chain Testnet (chain ID 46630) only.
///         Per-Safe modules are not deployed here: each Safe deploys its own through the factory.
///
///         forge script script/DeployTestnet.s.sol --rpc-url https://rpc.testnet.chain.robinhood.com \
///             --account <keystore-name> --broadcast
///
///         Without --broadcast this is a dry run. The script writes no address files; record the logged
///         addresses yourself. It refuses every chain except 46630, mainnet (4663) included.
contract DeployTestnet is Script {
    uint256 internal constant ROBINHOOD_TESTNET = 46630;

    error WrongChain(uint256 chainId);

    function run() external {
        if (block.chainid != ROBINHOOD_TESTNET) revert WrongChain(block.chainid);

        vm.startBroadcast();
        DrawletModuleFactory factory = new DrawletModuleFactory();
        ECDSAVerifier ecdsa = new ECDSAVerifier();
        // The ERC-7710 contracts are built with solc 0.8.23, so they are deployed from their artifacts.
        address registry = deployCode("LockdownRegistry.sol:LockdownRegistry");
        address lockdownEnforcer = deployCode("DrawletLockdownEnforcer.sol:DrawletLockdownEnforcer");
        address cosignEnforcer = deployCode("DrawletCosignEnforcer.sol:DrawletCosignEnforcer");
        vm.stopBroadcast();

        console.log("DrawletModuleFactory    ", address(factory));
        console.log("DrawletModule (impl)    ", address(factory.implementation()));
        console.log("ECDSAVerifier           ", address(ecdsa));
        console.log("LockdownRegistry        ", registry);
        console.log("DrawletLockdownEnforcer ", lockdownEnforcer);
        console.log("DrawletCosignEnforcer   ", cosignEnforcer);
    }
}

// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {AccuardAgentRegistry} from "../src/AccuardAgentRegistry.sol";

interface IERC20Meta {
    function decimals() external view returns (uint8);
    function symbol() external view returns (string memory);
}

/// @notice Deploys AccuardAgentRegistry to Robinhood Chain mainnet (chain ID 4663) only, reading the
///         ACRD token with a minimum of 10,000 ACRD.
///
///         forge script script/DeployAgentRegistry.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com \
///             --account <keystore-name> --broadcast
///
///         Without --broadcast this is a dry run. The script writes no address files; record the logged
///         address yourself. It refuses every chain except 4663, and refuses a token that is not ACRD
///         with 18 decimals. The contract is not audited.
contract DeployAgentRegistry is Script {
    uint256 internal constant ROBINHOOD_MAINNET = 4663;
    /// The ACRD token on Robinhood Chain mainnet.
    address internal constant ACRD = 0x11a467d7e1a7d101aD25e42ca92239DC1878d01a;
    /// 10,000 ACRD: the same minimum the app and the threat feed use.
    uint256 internal constant MIN_BALANCE = 10_000e18;

    error WrongChain(uint256 chainId);
    error WrongToken();

    function run() external returns (AccuardAgentRegistry registry) {
        if (block.chainid != ROBINHOOD_MAINNET) revert WrongChain(block.chainid);
        if (ACRD.code.length == 0) revert WrongToken();
        if (IERC20Meta(ACRD).decimals() != 18) revert WrongToken();
        if (keccak256(bytes(IERC20Meta(ACRD).symbol())) != keccak256("ACRD")) revert WrongToken();

        vm.startBroadcast();
        registry = new AccuardAgentRegistry(ACRD, MIN_BALANCE);
        vm.stopBroadcast();

        console.log("AccuardAgentRegistry ", address(registry));
        console.log("token (ACRD)         ", address(registry.token()));
        console.log("minBalance           ", registry.minBalance());
    }
}

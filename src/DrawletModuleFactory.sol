// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";
import {DrawletModule} from "./DrawletModule.sol";

/// @title DrawletModuleFactory
/// @notice Makes one DrawletModule clone per Safe. The Safe itself must call `deployModule` (as an owner
///         transaction), so the clone's `safe` is always the caller and nobody can pre-configure a module
///         for someone else's Safe. The Safe then enables the module with `enableModule`.
contract DrawletModuleFactory {
    DrawletModule public immutable implementation;

    event ModuleDeployed(address indexed safe, address indexed module, bytes32 salt);

    constructor() {
        implementation = new DrawletModule(address(this));
    }

    /// @param salt Lets one Safe make more than one module (for example, one per agent).
    function deployModule(DrawletModule.InitParams calldata params, bytes32 salt)
        external
        returns (DrawletModule module)
    {
        module = DrawletModule(Clones.cloneDeterministic(address(implementation), _salt(msg.sender, salt)));
        // The clone was created by this call and runs only our own code, so nothing can reenter here.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ModuleDeployed(msg.sender, address(module), salt);
        module.initialize(msg.sender, params);
    }

    function predictModule(address safe, bytes32 salt) external view returns (address) {
        return Clones.predictDeterministicAddress(address(implementation), _salt(safe, salt));
    }

    function _salt(address safe, bytes32 salt) private pure returns (bytes32) {
        return keccak256(abi.encode(safe, salt));
    }
}

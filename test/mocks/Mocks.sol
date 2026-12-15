// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ISignatureVerifier} from "../../src/interfaces/ISignatureVerifier.sol";

contract MockERC20 is ERC20 {
    uint8 private immutable _decimals;

    constructor(string memory name, string memory symbol, uint8 decimals_) ERC20(name, symbol) {
        _decimals = decimals_;
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    /// @dev OpenZeppelin 5 dropped increaseAllowance; many deployed tokens still have it.
    function increaseAllowance(address spender, uint256 added) external returns (bool) {
        _approve(msg.sender, spender, allowance(msg.sender, spender) + added);
        return true;
    }
}

/// @dev Signals failure by returning false instead of reverting (USDT-style tokens on some chains).
contract FalseToken {
    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

/// @dev Stands in for a DEX router or any contract the agent may call.
contract MockRouter {
    uint256 public pokes;

    function poke() external payable {
        ++pokes;
    }

    function bigSwap() external payable {
        ++pokes;
    }

    /// @dev Pulls `amount` of `token` from the caller with whatever allowance the caller gave.
    function pull(address token, address from, uint256 amount) external {
        ERC20(token).transferFrom(from, address(this), amount);
    }
}

/// @notice TEST ONLY. Stands in for a post-quantum (ML-DSA) verifier behind ISignatureVerifier. It is not
///         post-quantum and not secure: a "signature" is keccak256(publicKey, digest).
contract MockPQVerifier is ISignatureVerifier {
    function schemeId() external pure returns (uint16) {
        return 2; // ML-DSA-44, reserved
    }

    function verify(bytes32 digest, bytes calldata publicKey, bytes calldata signature) external pure returns (bool) {
        return keccak256(signature) == keccak256(abi.encodePacked(keccak256(abi.encodePacked(publicKey, digest))));
    }

    function sign(bytes32 digest, bytes memory publicKey) external pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encodePacked(publicKey, digest)));
    }
}

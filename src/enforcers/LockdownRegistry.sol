// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.23;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";
import {ILockdownRegistry} from "../interfaces/ILockdownRegistry.sol";

/// @title LockdownRegistry
/// @notice Lockdown levels for MetaMask smart accounts (ERC-7710 delegators), read by
///         AccuardLockdownEnforcer. Each delegator controls its own entry:
///         - the delegator, its guardian or its firewall may raise the level;
///         - only the delegator may lower it;
///         - optional dead-man switch: if the firewall's heartbeat is older than `heartbeatTimeout`,
///           the effective level is at least Restricted.
/// @dev Pinned to 0.8.23 so the 0.8.23 enforcer tests can deploy it directly. Unlike AccuardModule,
///      lowering here is instant: v0.1 keeps the registry small. AccuardLockdownEnforcer refuses any
///      execution that targets this registry, so a delegate cannot lower its delegator's level.
contract LockdownRegistry is ILockdownRegistry {
    uint8 public constant NORMAL = 0;
    uint8 public constant CAUTIOUS = 1;
    uint8 public constant RESTRICTED = 2;
    uint8 public constant FROZEN = 3;

    struct Account {
        uint8 level;
        uint32 heartbeatTimeout; // 0 = dead-man switch off
        uint64 lastHeartbeat;
        address guardian;
        address firewall;
    }

    mapping(address delegator => Account) public accounts;

    event LevelRaised(address indexed delegator, uint8 from, uint8 to, address indexed by);
    event LevelLowered(address indexed delegator, uint8 from, uint8 to);
    event GuardianSet(address indexed delegator, address guardian);
    event FirewallSet(address indexed delegator, address firewall);
    event HeartbeatTimeoutSet(address indexed delegator, uint32 timeout);
    event Heartbeat(address indexed delegator, uint64 at);

    error InvalidLevel(uint8 level);
    error NotARaise(uint8 current, uint8 requested);
    error NotALowering(uint8 current, uint8 requested);
    error NotAllowedToRaise();
    error NotFirewall();

    function setGuardian(address guardian) external {
        accounts[msg.sender].guardian = guardian;
        emit GuardianSet(msg.sender, guardian);
    }

    function setFirewall(address firewall) external {
        accounts[msg.sender].firewall = firewall;
        emit FirewallSet(msg.sender, firewall);
    }

    /// @notice Turn the dead-man switch on (non-zero) or off (zero). Starts a fresh heartbeat period.
    function setHeartbeatTimeout(uint32 timeout) external {
        Account storage a = accounts[msg.sender];
        a.heartbeatTimeout = timeout;
        a.lastHeartbeat = SafeCast.toUint64(block.timestamp);
        emit HeartbeatTimeoutSet(msg.sender, timeout);
    }

    function raise(address delegator, uint8 to) external {
        Account storage a = accounts[delegator];
        bool ok = msg.sender == delegator || (msg.sender == a.guardian && a.guardian != address(0))
            || (msg.sender == a.firewall && a.firewall != address(0));
        if (!ok) revert NotAllowedToRaise();
        if (to > FROZEN) revert InvalidLevel(to);
        uint8 from = a.level;
        if (to <= from) revert NotARaise(from, to);
        a.level = to;
        emit LevelRaised(delegator, from, to, msg.sender);
    }

    /// @notice Only the delegator itself can lower its own level.
    function lower(uint8 to) external {
        Account storage a = accounts[msg.sender];
        uint8 from = a.level;
        if (to >= from) revert NotALowering(from, to);
        a.level = to;
        emit LevelLowered(msg.sender, from, to);
    }

    function heartbeat(address delegator) external {
        Account storage a = accounts[delegator];
        if (msg.sender != a.firewall || a.firewall == address(0)) revert NotFirewall();
        uint64 now_ = SafeCast.toUint64(block.timestamp);
        a.lastHeartbeat = now_;
        emit Heartbeat(delegator, now_);
    }

    /// @inheritdoc ILockdownRegistry
    function effectiveLevel(address delegator) external view returns (uint8 lvl) {
        Account memory a = accounts[delegator];
        lvl = a.level;
        if (
            a.heartbeatTimeout != 0 && block.timestamp > uint256(a.lastHeartbeat) + a.heartbeatTimeout
                && lvl < RESTRICTED
        ) {
            lvl = RESTRICTED;
        }
    }
}

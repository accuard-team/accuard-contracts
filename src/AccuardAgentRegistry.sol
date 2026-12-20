// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

/// @notice The one question the registry asks the token.
interface IBalanceOf {
    function balanceOf(address owner) external view returns (uint256);
}

/// @title AccuardAgentRegistry
/// @notice A public list of AI agents, kept by wallets that hold the Accuard token (ACRD).
///
///         A wallet that holds at least `minBalance` of `token` may list up to `MAX_AGENTS` agent
///         addresses, each with a short URI that says what the agent is. A listing counts only while
///         its owner still holds enough: `isListed` reads the balance on every call, so a listing
///         lapses the moment the owner holds too little and comes back when they hold enough again.
///
///         Nothing is paid, staked or locked. The registry never holds a token, has no owner, no
///         admin and no upgrade path, and its two settings are fixed when it is deployed.
///
///         A listing is the owner's own statement. The registry does not inspect an agent, and being
///         listed says nothing about whether an agent is safe. Listings are kept per owner, so
///         listing an agent that is not yours takes nothing from its real owner: they can still list
///         it, and a reader decides which owner to believe.
/// @dev The balance is read at the time of the call. A wallet that borrows tokens for one
///      transaction can write a listing, but `isListed` is false as soon as the tokens are gone.
///      Not audited.
contract AccuardAgentRegistry {
    /// @notice The most agents one wallet may have listed at a time.
    uint256 public constant MAX_AGENTS = 5;
    /// @notice The longest URI a listing may carry, in bytes.
    uint256 public constant MAX_URI_BYTES = 256;

    /// @notice The token an owner must hold: ACRD.
    IBalanceOf public immutable token;
    /// @notice The least an owner must hold, in the token's smallest unit.
    uint256 public immutable minBalance;

    struct Listing {
        uint64 listedAt; // 0 = not listed
        uint64 updatedAt;
        string uri;
    }

    mapping(address owner => mapping(address agent => Listing)) private _listings;
    mapping(address owner => address[]) private _agents;

    event AgentListed(address indexed owner, address indexed agent, string uri);
    event AgentUpdated(address indexed owner, address indexed agent, string uri);
    event AgentUnlisted(address indexed owner, address indexed agent);

    error NotAToken(address token);
    error ZeroMinimum();
    error ZeroAgent();
    error HoldsTooLittle(uint256 balance, uint256 needed);
    error AlreadyListed(address agent);
    error NotListed(address agent);
    error TooManyAgents();
    error UriTooLong(uint256 length);

    constructor(address token_, uint256 minBalance_) {
        if (token_.code.length == 0) revert NotAToken(token_);
        if (minBalance_ == 0) revert ZeroMinimum();
        token = IBalanceOf(token_);
        minBalance = minBalance_;
    }

    /// @notice List `agent` under the caller. The caller must hold at least `minBalance`.
    function list(address agent, string calldata uri) external {
        if (agent == address(0)) revert ZeroAgent();
        _requireUri(uri);
        _requireHolder(msg.sender);
        Listing storage l = _listings[msg.sender][agent];
        if (l.listedAt != 0) revert AlreadyListed(agent);
        if (_agents[msg.sender].length >= MAX_AGENTS) revert TooManyAgents();

        uint64 now_ = SafeCast.toUint64(block.timestamp);
        l.listedAt = now_;
        l.updatedAt = now_;
        l.uri = uri;
        _agents[msg.sender].push(agent);
        emit AgentListed(msg.sender, agent, uri);
    }

    /// @notice Change the URI of one of the caller's listings. The caller must still hold enough.
    function update(address agent, string calldata uri) external {
        _requireUri(uri);
        _requireHolder(msg.sender);
        Listing storage l = _listings[msg.sender][agent];
        if (l.listedAt == 0) revert NotListed(agent);
        l.updatedAt = SafeCast.toUint64(block.timestamp);
        l.uri = uri;
        emit AgentUpdated(msg.sender, agent, uri);
    }

    /// @notice Remove one of the caller's listings. Always allowed, whatever the caller holds.
    function unlist(address agent) external {
        if (_listings[msg.sender][agent].listedAt == 0) revert NotListed(agent);
        delete _listings[msg.sender][agent];

        address[] storage agents = _agents[msg.sender];
        uint256 n = agents.length;
        for (uint256 i = 0; i < n; ++i) {
            if (agents[i] == agent) {
                agents[i] = agents[n - 1];
                agents.pop();
                break;
            }
        }
        emit AgentUnlisted(msg.sender, agent);
    }

    /// @notice True when `owner` holds at least `minBalance` of the token right now.
    function holds(address owner) public view returns (bool) {
        return token.balanceOf(owner) >= minBalance;
    }

    /// @notice True when `owner` has listed `agent` and still holds enough right now.
    function isListed(address owner, address agent) external view returns (bool) {
        return _listings[owner][agent].listedAt != 0 && holds(owner);
    }

    /// @notice What `owner` wrote for `agent`, whether or not the owner still holds enough.
    ///         `listedAt` is 0 when there is no listing.
    function listing(address owner, address agent)
        external
        view
        returns (uint64 listedAt, uint64 updatedAt, string memory uri)
    {
        Listing storage l = _listings[owner][agent];
        return (l.listedAt, l.updatedAt, l.uri);
    }

    /// @notice Every agent `owner` has listed, whether or not the owner still holds enough.
    function agentsOf(address owner) external view returns (address[] memory) {
        return _agents[owner];
    }

    function _requireHolder(address owner) private view {
        uint256 balance = token.balanceOf(owner);
        if (balance < minBalance) revert HoldsTooLittle(balance, minBalance);
    }

    function _requireUri(string calldata uri) private pure {
        if (bytes(uri).length > MAX_URI_BYTES) revert UriTooLong(bytes(uri).length);
    }
}

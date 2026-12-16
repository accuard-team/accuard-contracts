// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.28;

import {ISafe} from "./interfaces/ISafe.sol";
import {ISignatureVerifier} from "./interfaces/ISignatureVerifier.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

/// @title AccuardModule
/// @notice A Safe module that lets an AI agent's key spend from a Safe, but only inside a policy the Safe
///         itself set. The agent is not a Safe owner. Every move it asks for goes through `execute`, which
///         reads the call, applies the rules below, and only then asks the Safe to run it (always as a
///         plain CALL, never a DELEGATECALL).
///
///         Rules, all deny-by-default:
///         - Native value and ERC-20 `transfer`, `approve`, `increaseAllowance`, `transferFrom` and Permit2
///           `approve` are decoded strictly. Every other call needs an explicit (target, selector) permission.
///         - Per-token `maxPerTx` and a rolling 24-hour cap. Approvals count against both.
///         - Approvals of 2^128 or more, and `setApprovalForAll`, are refused outright.
///         - Spenders must be allowlisted. Recipients must be allowlisted, unless the Safe opted in to
///           unlisted recipients; then a first payment above a threshold waits in a delay queue.
///         - Above a per-token threshold the firewall must co-sign (classical, plus post-quantum if set).
///         - Lockdown levels, a dead-man switch on the firewall's heartbeat, and delayed loosening.
///
/// @dev One clone per Safe, made by AccuardModuleFactory. Storage is never shared between Safes.
contract AccuardModule {
    // ---------------------------------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------------------------------

    /// @notice Normal -> Cautious (limits halved) -> Restricted (allowlisted recipients only, no approvals,
    ///         no contract calls, no new-recipient queue) -> Frozen (nothing).
    enum Level {
        Normal,
        Cautious,
        Restricted,
        Frozen
    }

    /// @notice Limits for one token, in the token's smallest unit. address(0) is the native coin.
    ///         A token with maxPerTx == 0 or dailyCap == 0 is not configured, and nothing moves it.
    struct TokenPolicy {
        uint128 maxPerTx;
        uint128 dailyCap; // rolling 24 hours, not a calendar day
        uint128 cosignAbove; // amounts above this need the firewall's co-signature
        uint128 queueAbove; // first payments above this to an unlisted recipient are queued
    }

    struct CallPermission {
        address target;
        bytes4 selector;
        uint8 flags; // CALL_ALLOWED, optionally | CALL_COSIGN | CALL_VALUE
    }

    struct InitParams {
        address agent;
        address guardian;
        address firewall;
        address permit2;
        ISignatureVerifier classicalVerifier;
        bytes classicalKey;
        ISignatureVerifier pqVerifier;
        bytes pqKey;
        uint32 heartbeatTimeout;
        uint32 loosenDelay;
        uint32 queueDelay;
        bool allowUnlistedRecipients;
        address[] tokens;
        TokenPolicy[] policies;
        address[] allowlist;
        CallPermission[] calls;
    }

    struct VerifierSlot {
        ISignatureVerifier verifier;
        uint16 schemeId;
        bytes publicKey;
    }

    struct Window {
        uint128 total;
        uint64 head;
        uint64 tail;
    }

    struct Spend {
        uint64 at;
        uint192 amount;
    }

    struct QueuedPayment {
        bytes32 callHash;
        uint64 executableAt;
        uint64 expiresAt;
        bool cosigned; // carried a valid co-signature when it was queued
    }

    /// @dev What one call does, as read from its calldata.
    struct Plan {
        uint256 native; // native value sent
        bool tokenCall; // ERC-20 or Permit2 move/approval
        address token;
        uint256 amount;
        bool approval;
        address spender;
        bool hasPayee; // someone receives funds
        address payee;
        bool generic; // allowlisted (target, selector) call
        bool cosignAlways;
        bool increase; // increaseAllowance: the resulting allowance is checked too
    }

    // ---------------------------------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------------------------------

    string public constant NAME = "AccuardModule";
    string public constant VERSION = "0.1.0";

    uint256 public constant WINDOW = 24 hours;
    /// @notice Most expired spend records removed in one call. More are removed by `prune`.
    ///         Leftovers are still counted, so the cap only ever reads high, never low.
    uint256 public constant MAX_PRUNE = 32;
    /// @notice Approvals at or above this are treated as unlimited and refused.
    uint256 public constant UNLIMITED_APPROVAL = 2 ** 128;
    uint64 public constant QUEUE_GRACE = 3 days;
    uint256 public constant CHANGE_GRACE = 7 days;
    uint32 public constant MIN_LOOSEN_DELAY = 1 hours;
    uint32 public constant MIN_QUEUE_DELAY = 10 minutes;
    uint32 public constant MAX_DELAY = 30 days;
    uint32 public constant MIN_HEARTBEAT_TIMEOUT = 5 minutes;

    uint8 public constant CALL_ALLOWED = 1;
    uint8 public constant CALL_COSIGN = 2;
    /// @notice Without this flag a permitted contract call may not carry native value.
    uint8 public constant CALL_VALUE = 4;

    bytes32 public constant COSIGN_TYPEHASH = keccak256(
        "Cosign(address safe,address to,uint256 value,bytes32 dataHash,uint256 nonce,uint256 deadline,uint256 chainId)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes4 internal constant TRANSFER = 0xa9059cbb; // transfer(address,uint256)
    bytes4 internal constant APPROVE = 0x095ea7b3; // approve(address,uint256)
    bytes4 internal constant INCREASE_ALLOWANCE = 0x39509351; // increaseAllowance(address,uint256)
    bytes4 internal constant TRANSFER_FROM = 0x23b872dd; // transferFrom(address,address,uint256)
    bytes4 internal constant SET_APPROVAL_FOR_ALL = 0xa22cb465; // setApprovalForAll(address,bool)
    bytes4 internal constant PERMIT2_APPROVE = 0x87517c45; // approve(address,address,uint160,uint48)

    address public immutable FACTORY;

    // ---------------------------------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------------------------------

    address public safe;
    Level public level;
    uint64 public lastHeartbeat;
    bool private _initialized;

    address public agent;
    uint32 public heartbeatTimeout;
    uint32 public loosenDelay;
    uint32 public queueDelay;

    address public guardian;
    bool public allowUnlistedRecipients;

    address public firewall;
    address public permit2;

    uint256 public nonce;
    uint256 public queueCount;
    uint256 public changeCount;

    VerifierSlot internal _classical;
    VerifierSlot internal _pq;

    mapping(address token => TokenPolicy) internal _policies;
    mapping(address token => Window) internal _windows;
    mapping(address token => mapping(uint256 index => Spend)) internal _spends;
    mapping(address who => bool) public isAllowlisted;
    /// @notice An unlisted address becomes known for one token once a payment of that token to it has served
    ///         the queue delay. Small payments below queueAbove do not make an address known, so they cannot be
    ///         used to skip the queue for a larger payment later; known status for a cheap token does not
    ///         carry over to another token. The Safe can forget an address at once (`forgetRecipient`).
    mapping(address who => mapping(address token => bool)) public isKnownRecipient;
    mapping(address target => mapping(bytes4 selector => uint8 flags)) public callPermission;
    mapping(uint256 id => QueuedPayment) public queuedPayments;
    mapping(bytes32 id => uint64 eta) public changeEta;

    bool private transient _locked;
    bool private transient _applying;

    // ---------------------------------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------------------------------

    event Initialized(address indexed safe, address indexed agent);
    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes32 dataHash, bool cosigned);
    event Spent(address indexed token, uint256 amount, uint256 windowTotal);
    event RecipientKnown(address indexed recipient, address indexed token);
    event RecipientForgotten(address indexed recipient, address indexed token);
    event PaymentQueued(
        uint256 indexed id, address indexed to, uint256 value, bytes data, uint64 executableAt, uint64 expiresAt
    );
    event QueuedPaymentExecuted(uint256 indexed id);
    event QueuedPaymentCancelled(uint256 indexed id, address indexed by);
    event LockdownRaised(Level from, Level to, address indexed by);
    event LockdownLowered(Level from, Level to);
    event Heartbeat(uint64 at, bool viaCosign);
    event ChangeScheduled(bytes32 indexed id, uint256 salt, bytes call, uint64 eta);
    event ChangeApplied(bytes32 indexed id);
    event ChangeCancelled(bytes32 indexed id);
    event TokenPolicySet(address indexed token, TokenPolicy policy);
    event AllowlistSet(address indexed who, bool allowed);
    event UnlistedRecipientsSet(bool allowed);
    event CallPermissionSet(address indexed target, bytes4 indexed selector, uint8 flags);
    event AgentSet(address indexed agent);
    event GuardianSet(address indexed guardian);
    event FirewallSet(address indexed firewall);
    event Permit2Set(address indexed permit2);
    event VerifierSet(bool indexed postQuantum, address verifier, uint16 schemeId, bytes32 publicKeyHash);
    event HeartbeatTimeoutSet(uint32 timeout);
    event LoosenDelaySet(uint32 delay);
    event QueueDelaySet(uint32 delay);
    event NonceBumped(uint256 nonce);

    // ---------------------------------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------------------------------

    error AlreadyInitialized();
    error NotFactory();
    error NotAgent();
    error NotSafe();
    error NotSafeOrGuardian();
    error NotAllowedToRaise();
    error NotFirewall();
    error Reentrancy();
    error DeadlineExpired(uint256 deadline);
    error BadNonce(uint256 expected, uint256 given);
    error LockdownFrozen();
    error ForbiddenTarget(address target);
    error EmptyCall();
    error UnreadableCalldata();
    error DirtyAddress();
    error ValueWithTokenCall();
    error ApprovalForAllBlocked();
    error Permit2CallBlocked(bytes4 selector);
    error UnsupportedAssetCall(bytes4 selector);
    error CallNotAllowed(address target, bytes4 selector);
    error ContractCallsRestricted();
    error TokenNotConfigured(address token);
    error MaxPerTxExceeded(address token, uint256 amount, uint256 maxPerTx);
    error DailyCapExceeded(address token, uint256 spentInWindow, uint256 amount, uint256 cap);
    error UnlimitedApproval(uint256 amount);
    error ApprovalsRestricted();
    error SpenderNotAllowlisted(address spender);
    error ZeroRecipient();
    error RecipientNotAllowlisted(address recipient);
    error CosignRequired();
    error CosignerNotConfigured();
    error SchemeMismatch(uint16 expected, uint16 given);
    error InvalidCosignature(bool postQuantum);
    error ModuleCallFailed(bytes returnData);
    error TokenCallReturnedFalse();
    error UnknownQueuedPayment(uint256 id);
    error QueuedPaymentMismatch();
    error QueuedPaymentNotReady(uint64 executableAt);
    error QueuedPaymentExpired(uint64 expiresAt);
    error NotARaise();
    error NotALowering();
    error LockdownChanged(Level expected, Level current);
    error QueuedPaymentNeedsCosign();
    error ValueNotPermitted(address target, bytes4 selector);
    error UnreadableAllowance();
    error LooseningMustBeScheduled();
    error NotAConfigCall();
    error UnknownChange(bytes32 id);
    error ChangeNotReady(uint64 eta);
    error ChangeExpired(uint64 eta);
    error InvalidConfig();
    error ReservedSelector(bytes4 selector);

    // ---------------------------------------------------------------------------------------------
    // Setup
    // ---------------------------------------------------------------------------------------------

    constructor(address factory) {
        if (factory == address(0)) revert InvalidConfig();
        FACTORY = factory;
        _initialized = true; // the implementation itself is never usable
    }

    /// @notice Called once by the factory, in the same transaction that creates the clone.
    function initialize(address safe_, InitParams calldata p) external {
        if (msg.sender != FACTORY) revert NotFactory();
        if (_initialized) revert AlreadyInitialized();
        if (safe_ == address(0)) revert InvalidConfig();
        _initialized = true;
        safe = safe_;
        lastHeartbeat = SafeCast.toUint64(block.timestamp);

        _setAgent(p.agent);
        _setGuardian(p.guardian);
        _setFirewall(p.firewall);
        _setPermit2(p.permit2);
        _setVerifier(false, p.classicalVerifier, p.classicalKey);
        _setVerifier(true, p.pqVerifier, p.pqKey);
        _setHeartbeatTimeout(p.heartbeatTimeout);
        _setLoosenDelay(p.loosenDelay);
        _setQueueDelay(p.queueDelay);
        _setAllowUnlisted(p.allowUnlistedRecipients);
        if (p.tokens.length != p.policies.length) revert InvalidConfig();
        for (uint256 i; i < p.tokens.length; ++i) {
            _setTokenPolicy(p.tokens[i], p.policies[i]);
        }
        for (uint256 i; i < p.allowlist.length; ++i) {
            _setAllowlisted(p.allowlist[i], true);
        }
        for (uint256 i; i < p.calls.length; ++i) {
            _setCallPermission(p.calls[i].target, p.calls[i].selector, p.calls[i].flags);
        }
        emit Initialized(safe_, p.agent);
    }

    // ---------------------------------------------------------------------------------------------
    // Agent entry points
    // ---------------------------------------------------------------------------------------------

    /// @notice Ask the Safe to make one call. Reverts unless the policy allows it.
    /// @param nonce_ Must equal `nonce`. Every call that does not revert uses it up.
    /// @param deadline Last timestamp at which this call may run.
    /// @param cosignature abi.encode(uint16 classicalScheme, bytes classicalSig, uint16 pqScheme, bytes pqSig),
    ///        over `cosignDigest(...)`. Empty when no co-signature is needed.
    /// @return queueId 0 if the call ran now, otherwise the ID of the queued payment.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 nonce_,
        uint256 deadline,
        bytes calldata cosignature
    ) external returns (uint256 queueId) {
        _lock();
        if (msg.sender != agent) revert NotAgent();
        if (block.timestamp > deadline) revert DeadlineExpired(deadline);
        if (nonce_ != nonce) revert BadNonce(nonce, nonce_);
        nonce = nonce_ + 1;

        Level lvl = effectiveLevel();
        if (lvl == Level.Frozen) revert LockdownFrozen();

        Plan memory p = _plan(to, value, data);
        (bool needCosign, bool needQueue) = _evaluate(p, lvl, false);

        if (needCosign) {
            _verifyCosign(cosignDigest(to, value, data, nonce_, deadline), cosignature);
        }

        // A valid co-signature proves the firewall is alive. It counts as a heartbeat only after the
        // checks above, so it never helps the call that carries it past the dead-man switch.
        // Only while a firewall is configured: removing the firewall (instant) must reliably trip the switch.
        if (needCosign && firewall != address(0)) {
            lastHeartbeat = SafeCast.toUint64(block.timestamp);
            emit Heartbeat(SafeCast.toUint64(block.timestamp), true);
        }

        if (needQueue) {
            queueId = _enqueue(to, value, data, needCosign);
        } else {
            _commit(p, lvl, false);
            // Emitted before the Safe call so no reentrant path can reorder it; a revert drops it anyway.
            emit Executed(nonce_, to, value, keccak256(data), needCosign);
            _call(to, value, data, p.tokenCall);
        }
        _unlock();
    }

    /// @notice Run a queued payment once its delay has passed. Every rule except the queue itself is checked
    ///         again, against today's policy and level. If the payment needs a co-signature now (for example
    ///         because Cautious halved the threshold) and was not co-signed when queued, it cannot run.
    function executeQueued(uint256 id, address to, uint256 value, bytes calldata data) external {
        _lock();
        if (msg.sender != agent) revert NotAgent();
        QueuedPayment memory q = queuedPayments[id];
        if (q.executableAt == 0) revert UnknownQueuedPayment(id);
        if (q.callHash != _callHash(to, value, data)) revert QueuedPaymentMismatch();
        if (block.timestamp < q.executableAt) revert QueuedPaymentNotReady(q.executableAt);
        if (block.timestamp > q.expiresAt) revert QueuedPaymentExpired(q.expiresAt);
        delete queuedPayments[id];

        Level lvl = effectiveLevel();
        if (lvl == Level.Frozen) revert LockdownFrozen();
        Plan memory p = _plan(to, value, data);
        (bool needCosign,) = _evaluate(p, lvl, true);
        if (needCosign && !q.cosigned) revert QueuedPaymentNeedsCosign();
        _commit(p, lvl, true);
        emit QueuedPaymentExecuted(id);
        _call(to, value, data, p.tokenCall);
        _unlock();
    }

    // ---------------------------------------------------------------------------------------------
    // Safe, guardian and firewall entry points
    // ---------------------------------------------------------------------------------------------

    function cancelQueued(uint256 id) external {
        if (msg.sender != safe && (msg.sender != guardian || guardian == address(0))) revert NotSafeOrGuardian();
        if (queuedPayments[id].executableAt == 0) revert UnknownQueuedPayment(id);
        delete queuedPayments[id];
        emit QueuedPaymentCancelled(id, msg.sender);
    }

    /// @notice Raise the lockdown level. The Safe, the guardian or the firewall may do this, instantly.
    function raiseLockdown(Level to) external {
        bool ok = msg.sender == safe || (msg.sender == guardian && guardian != address(0))
            || (msg.sender == firewall && firewall != address(0));
        if (!ok) revert NotAllowedToRaise();
        Level from = level;
        if (to <= from) revert NotARaise();
        level = to;
        emit LockdownRaised(from, to, msg.sender);
    }

    /// @notice Lower the lockdown level. Only the Safe, and only through `scheduleChange` (it is a loosening).
    ///         `from` must still be the stored level when the change is applied, so a lowering scheduled before
    ///         an incident cannot undo a freeze raised during it.
    function lowerLockdown(Level from, Level to) external {
        _authorizeConfig(true);
        if (level != from) revert LockdownChanged(from, level);
        if (to >= from) revert NotALowering();
        level = to;
        emit LockdownLowered(from, to);
    }

    /// @notice The firewall says it is alive. If it stays silent for `heartbeatTimeout`, the effective level
    ///         is at least Restricted.
    function heartbeat() external {
        if (msg.sender != firewall || firewall == address(0)) revert NotFirewall();
        lastHeartbeat = SafeCast.toUint64(block.timestamp);
        emit Heartbeat(SafeCast.toUint64(block.timestamp), false);
    }

    /// @notice Invalidate every co-signature issued for the current nonce. Instant.
    function bumpNonce() external {
        if (msg.sender != safe) revert NotSafe();
        uint256 n = nonce + 1;
        nonce = n;
        emit NonceBumped(n);
    }

    /// @notice Forget that `who` received a delayed payment of `token`. Instant (a tightening).
    function forgetRecipient(address who, address token) external {
        if (msg.sender != safe) revert NotSafe();
        isKnownRecipient[who][token] = false;
        emit RecipientForgotten(who, token);
    }

    /// @notice Remove up to `maxSteps` expired spend records for `token`. Anyone may call it.
    function prune(address token, uint256 maxSteps) external {
        _prune(token, maxSteps);
    }

    // ---------------------------------------------------------------------------------------------
    // Delayed loosening
    // ---------------------------------------------------------------------------------------------

    /// @notice Schedule a config call (one of this contract's setters). It can be applied after `loosenDelay`
    ///         and up to CHANGE_GRACE later. Tightening calls can be made directly and take effect at once.
    function scheduleChange(bytes calldata call) external returns (bytes32 id) {
        if (msg.sender != safe) revert NotSafe();
        // forge-lint: disable-next-line(unsafe-typecast)
        if (call.length < 4 || !_isConfigSelector(bytes4(call[:4]))) revert NotAConfigCall(); // safe: length checked
        uint256 salt = ++changeCount;
        id = keccak256(abi.encode(call, salt));
        uint64 eta = SafeCast.toUint64(block.timestamp) + loosenDelay;
        changeEta[id] = eta;
        emit ChangeScheduled(id, salt, call, eta);
    }

    /// @notice Apply a scheduled change once it is due. Only the Safe: applying is a second, deliberate owner
    ///         action, so nobody can push a stale loosening through in the middle of an incident.
    function applyChange(bytes calldata call, uint256 salt) external {
        if (msg.sender != safe) revert NotSafe();
        bytes32 id = keccak256(abi.encode(call, salt));
        uint64 eta = changeEta[id];
        if (eta == 0) revert UnknownChange(id);
        if (block.timestamp < eta) revert ChangeNotReady(eta);
        if (block.timestamp > eta + CHANGE_GRACE) revert ChangeExpired(eta);
        delete changeEta[id];
        emit ChangeApplied(id);
        _applying = true;
        (bool ok, bytes memory ret) = address(this).call(call);
        _applying = false;
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 0x20), mload(ret))
            }
        }
    }

    function cancelChange(bytes32 id) external {
        if (msg.sender != safe) revert NotSafe();
        if (changeEta[id] == 0) revert UnknownChange(id);
        delete changeEta[id];
        emit ChangeCancelled(id);
    }

    // ---------------------------------------------------------------------------------------------
    // Config setters. Callable by the Safe directly when the change tightens the policy; a loosening
    // must come through scheduleChange/applyChange.
    // ---------------------------------------------------------------------------------------------

    function setTokenPolicy(address token, TokenPolicy calldata policy) external {
        TokenPolicy memory old = _policies[token];
        _authorizeConfig(
            policy.maxPerTx > old.maxPerTx || policy.dailyCap > old.dailyCap || policy.cosignAbove > old.cosignAbove
                || policy.queueAbove > old.queueAbove
        );
        _setTokenPolicy(token, policy);
    }

    function setAllowlisted(address who, bool allowed) external {
        _authorizeConfig(allowed && !isAllowlisted[who]);
        _setAllowlisted(who, allowed);
    }

    function setAllowUnlistedRecipients(bool allowed) external {
        _authorizeConfig(allowed && !allowUnlistedRecipients);
        _setAllowUnlisted(allowed);
    }

    function setCallPermission(address target, bytes4 selector, uint8 flags) external {
        uint8 old = callPermission[target][selector];
        bool newAllowed = flags & CALL_ALLOWED != 0;
        bool loosening = newAllowed
            && (old & CALL_ALLOWED == 0
                || (old & CALL_COSIGN != 0 && flags & CALL_COSIGN == 0)
                || (old & CALL_VALUE == 0 && flags & CALL_VALUE != 0));
        _authorizeConfig(loosening);
        _setCallPermission(target, selector, flags);
    }

    function setAgent(address agent_) external {
        _authorizeConfig(agent_ != address(0) && agent_ != agent);
        _setAgent(agent_);
    }

    /// @notice Instant, including removal. Removing a guardian does weaken oversight, but a hostile guardian
    ///         (freezing again and again, cancelling every queued payment) must be removable at once; if its
    ///         removal were delayed, it could grief for the whole delay. The Safe and the firewall can still
    ///         raise the lockdown without it.
    function setGuardian(address guardian_) external {
        _authorizeConfig(false);
        _setGuardian(guardian_);
    }

    function setFirewall(address firewall_) external {
        _authorizeConfig(firewall_ != address(0) && firewall_ != firewall);
        _setFirewall(firewall_);
    }

    function setPermit2(address permit2_) external {
        _authorizeConfig(permit2_ != address(0) && permit2_ != permit2);
        _setPermit2(permit2_);
    }

    /// @notice Replacing or adding the classical verifier is a loosening; removing it (zero) is not: with
    ///         no classical verifier, nothing that needs a co-signature can run.
    function setClassicalVerifier(ISignatureVerifier verifier, bytes calldata publicKey) external {
        _authorizeConfig(address(verifier) != address(0));
        _setVerifier(false, verifier, publicKey);
    }

    /// @notice Adding a post-quantum verifier where there was none is a tightening. Replacing or removing
    ///         one is a loosening.
    function setPqVerifier(ISignatureVerifier verifier, bytes calldata publicKey) external {
        _authorizeConfig(address(_pq.verifier) != address(0));
        _setVerifier(true, verifier, publicKey);
    }

    function setHeartbeatTimeout(uint32 timeout) external {
        _authorizeConfig(timeout > heartbeatTimeout);
        _setHeartbeatTimeout(timeout);
    }

    function setLoosenDelay(uint32 delay) external {
        _authorizeConfig(delay < loosenDelay);
        _setLoosenDelay(delay);
    }

    function setQueueDelay(uint32 delay) external {
        _authorizeConfig(delay < queueDelay);
        _setQueueDelay(delay);
    }

    // ---------------------------------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------------------------------

    /// @notice The level in force: the stored level, raised to Restricted if the firewall's heartbeat is stale.
    function effectiveLevel() public view returns (Level lvl) {
        lvl = level;
        if (block.timestamp > uint256(lastHeartbeat) + heartbeatTimeout && lvl < Level.Restricted) {
            lvl = Level.Restricted;
        }
    }

    function domainSeparator() public view returns (bytes32) {
        return
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(NAME)), keccak256("1"), block.chainid, address(this)));
    }

    /// @notice The EIP-712 digest the firewall co-signs. Binds the Safe, the call, the nonce, the deadline and
    ///         the chain (in the struct and again in the domain), and this module (domain).
    function cosignDigest(address to, uint256 value, bytes calldata data, uint256 nonce_, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(COSIGN_TYPEHASH, safe, to, value, keccak256(data), nonce_, deadline, block.chainid)
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function tokenPolicy(address token) external view returns (TokenPolicy memory) {
        return _policies[token];
    }

    /// @notice Policy after the lockdown level is applied (halved in Cautious).
    function effectiveTokenPolicy(address token) external view returns (TokenPolicy memory) {
        return _effectivePolicy(token, effectiveLevel());
    }

    /// @notice Amount of `token` counted in the current rolling window (may read high until pruned).
    function spentInWindow(address token) external view returns (uint256) {
        return _windowTotal(token);
    }

    function classicalVerifier() external view returns (VerifierSlot memory) {
        return _classical;
    }

    function pqVerifier() external view returns (VerifierSlot memory) {
        return _pq;
    }

    // ---------------------------------------------------------------------------------------------
    // Reading a call
    // ---------------------------------------------------------------------------------------------

    function _plan(address to, uint256 value, bytes calldata data) internal view returns (Plan memory p) {
        if (to == safe || to == address(this) || to == address(0)) revert ForbiddenTarget(to);
        p.native = value;

        if (data.length == 0) {
            if (value == 0) revert EmptyCall();
            p.hasPayee = true;
            p.payee = to;
            return p;
        }
        if (data.length < 4) revert UnreadableCalldata();
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes4 sel = bytes4(data[:4]); // safe: length checked above

        if (sel == SET_APPROVAL_FOR_ALL) revert ApprovalForAllBlocked();

        address p2 = permit2;
        if (p2 != address(0) && to == p2) {
            if (sel != PERMIT2_APPROVE) revert Permit2CallBlocked(sel);
            if (data.length != 132) revert UnreadableCalldata();
            if (value != 0) revert ValueWithTokenCall();
            p.tokenCall = true;
            p.token = _addressAt(data, 4);
            p.approval = true;
            p.spender = _addressAt(data, 36);
            uint256 amount = _wordAt(data, 68);
            if (amount >> 160 != 0 || _wordAt(data, 100) >> 48 != 0) revert UnreadableCalldata();
            p.amount = amount;
            return p;
        }

        if (sel == TRANSFER || sel == APPROVE || sel == INCREASE_ALLOWANCE) {
            if (data.length != 68) revert UnreadableCalldata();
            if (value != 0) revert ValueWithTokenCall();
            p.tokenCall = true;
            p.token = to;
            p.amount = _wordAt(data, 36);
            address who = _addressAt(data, 4);
            if (sel == TRANSFER) {
                p.hasPayee = true;
                p.payee = who;
            } else {
                p.approval = true;
                p.spender = who;
                p.increase = sel == INCREASE_ALLOWANCE;
            }
            return p;
        }

        if (sel == TRANSFER_FROM) {
            if (data.length != 100) revert UnreadableCalldata();
            if (value != 0) revert ValueWithTokenCall();
            _addressAt(data, 4); // `from` must be a clean address too
            p.tokenCall = true;
            p.token = to;
            p.hasPayee = true;
            p.payee = _addressAt(data, 36);
            p.amount = _wordAt(data, 68);
            return p;
        }

        if (_isReservedSelector(sel)) revert UnsupportedAssetCall(sel);

        uint8 flags = callPermission[to][sel];
        if (flags & CALL_ALLOWED == 0) revert CallNotAllowed(to, sel);
        if (value != 0 && flags & CALL_VALUE == 0) revert ValueNotPermitted(to, sel);
        p.generic = true;
        p.cosignAlways = flags & CALL_COSIGN != 0;
    }

    /// @dev Checks every rule without writing anything. Returns whether a co-signature and a queue are needed.
    function _evaluate(Plan memory p, Level lvl, bool fromQueue) internal view returns (bool cosign, bool queue) {
        if (p.generic && lvl >= Level.Restricted) revert ContractCallsRestricted();
        if (p.approval) _checkSpender(p.spender, p.amount, lvl);
        if (p.increase) _checkResultingAllowance(p.token, p.spender, p.amount, lvl);

        cosign = p.cosignAlways;
        if (p.native != 0) {
            if (_checkMove(address(0), p.native, lvl)) cosign = true;
        }
        if (p.tokenCall) {
            if (_checkMove(p.token, p.amount, lvl)) cosign = true;
        }
        if (p.hasPayee) {
            (address t, uint256 a) = p.tokenCall ? (p.token, p.amount) : (address(0), p.native);
            queue = _checkPayee(p.payee, t, a, lvl, fromQueue);
        }
        // A queued payment has served its delay. (Its co-signature is handled by executeQueued.)
        queue = queue && !fromQueue;
    }

    /// @dev increaseAllowance adds to what is already there, so approvals left unused could build up beyond the
    ///      caps over several days. The allowance after the call must itself fit maxPerTx and stay below 2^128.
    function _checkResultingAllowance(address token, address spender, uint256 added, Level lvl) internal view {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0xdd62ed3e, safe, spender));
        if (!ok || ret.length != 32) revert UnreadableAllowance();
        uint256 resulting = abi.decode(ret, (uint256)) + added;
        if (resulting >= UNLIMITED_APPROVAL) revert UnlimitedApproval(resulting);
        uint256 max = _effectivePolicy(token, lvl).maxPerTx;
        if (resulting > max) revert MaxPerTxExceeded(token, resulting, max);
    }

    function _checkMove(address token, uint256 amount, Level lvl) internal view returns (bool cosignNeeded) {
        TokenPolicy memory raw = _policies[token];
        if (raw.maxPerTx == 0 || raw.dailyCap == 0) revert TokenNotConfigured(token);
        TokenPolicy memory tp = _effectivePolicy(token, lvl);
        if (amount > tp.maxPerTx) revert MaxPerTxExceeded(token, amount, tp.maxPerTx);
        uint256 spent = _windowTotal(token);
        if (spent + amount > tp.dailyCap) revert DailyCapExceeded(token, spent, amount, tp.dailyCap);
        return amount > tp.cosignAbove;
    }

    function _checkSpender(address spender, uint256 amount, Level lvl) internal view {
        if (amount >= UNLIMITED_APPROVAL) revert UnlimitedApproval(amount);
        if (amount == 0) return; // revoking an approval is always allowed (short of Frozen)
        if (lvl >= Level.Restricted) revert ApprovalsRestricted();
        if (!isAllowlisted[spender]) revert SpenderNotAllowlisted(spender);
    }

    /// @return queue True when this is a first payment to an unlisted recipient above the queue threshold.
    function _checkPayee(address payee, address token, uint256 amount, Level lvl, bool fromQueue)
        internal
        view
        returns (bool queue)
    {
        if (payee == address(0)) revert ZeroRecipient();
        if (payee == safe || isAllowlisted[payee]) return false;
        if (lvl >= Level.Restricted || !allowUnlistedRecipients) revert RecipientNotAllowlisted(payee);
        if (isKnownRecipient[payee][token] || fromQueue) return false;
        return amount > _effectivePolicy(token, lvl).queueAbove;
    }

    function _effectivePolicy(address token, Level lvl) internal view returns (TokenPolicy memory tp) {
        tp = _policies[token];
        if (lvl == Level.Cautious) {
            tp.maxPerTx >>= 1;
            tp.dailyCap >>= 1;
            tp.cosignAbove >>= 1;
            tp.queueAbove >>= 1;
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Writing: spend records, queue, the Safe call
    // ---------------------------------------------------------------------------------------------

    function _commit(Plan memory p, Level lvl, bool fromQueue) internal {
        if (p.native != 0) _record(address(0), p.native, lvl);
        if (p.tokenCall) _record(p.token, p.amount, lvl);
        if (fromQueue && p.hasPayee && !isAllowlisted[p.payee] && p.payee != safe) {
            address t = p.tokenCall ? p.token : address(0);
            if (!isKnownRecipient[p.payee][t]) {
                isKnownRecipient[p.payee][t] = true;
                emit RecipientKnown(p.payee, t);
            }
        }
    }

    function _record(address token, uint256 amount, Level lvl) internal {
        if (amount == 0) return; // revocations and zero transfers take no cap and no storage
        Window memory w = _prune(token, MAX_PRUNE);
        uint256 cap = _effectivePolicy(token, lvl).dailyCap;
        uint256 total = uint256(w.total) + amount;
        // Re-checked here, after pruning, so the write itself enforces the cap.
        if (total > cap) revert DailyCapExceeded(token, w.total, amount, cap);
        _spends[token][w.tail] = Spend(SafeCast.toUint64(block.timestamp), SafeCast.toUint192(amount));
        _windows[token] = Window(SafeCast.toUint128(total), w.head, w.tail + 1);
        emit Spent(token, amount, total);
    }

    function _prune(address token, uint256 maxSteps) internal returns (Window memory w) {
        w = _windows[token];
        uint256 steps = 0;
        while (w.head < w.tail && steps < maxSteps) {
            Spend memory s = _spends[token][w.head];
            if (block.timestamp - s.at <= WINDOW) break;
            w.total -= SafeCast.toUint128(s.amount);
            delete _spends[token][w.head];
            ++w.head;
            ++steps;
        }
        if (steps != 0) _windows[token] = w;
    }

    /// @dev A spend at time t counts while block.timestamp - t <= WINDOW, so any closed 24-hour interval
    ///      holds at most one cap's worth.
    function _windowTotal(address token) internal view returns (uint256 total) {
        Window memory w = _windows[token];
        total = w.total;
        uint256 steps = 0;
        uint64 h = w.head;
        while (h < w.tail && steps < MAX_PRUNE) {
            Spend memory s = _spends[token][h];
            if (block.timestamp - s.at <= WINDOW) break;
            total -= s.amount;
            ++h;
            ++steps;
        }
    }

    function _enqueue(address to, uint256 value, bytes calldata data, bool cosigned) internal returns (uint256 id) {
        id = ++queueCount;
        uint64 at = SafeCast.toUint64(block.timestamp) + queueDelay;
        uint64 exp = at + QUEUE_GRACE;
        queuedPayments[id] = QueuedPayment(_callHash(to, value, data), at, exp, cosigned);
        emit PaymentQueued(id, to, value, data, at, exp);
    }

    function _call(address to, uint256 value, bytes calldata data, bool tokenCall) internal {
        // operation 0 = CALL. This module never asks for a DELEGATECALL.
        // Reentrancy: execute and executeQueued hold a transient lock across this call, and every state
        // change (nonce, spend records, queue entry) is written before it.
        // forge-lint: disable-next-line(reentrancy-no-eth)
        (bool ok, bytes memory ret) = ISafe(safe).execTransactionFromModuleReturnData(to, value, data, 0);
        if (!ok) revert ModuleCallFailed(ret);
        // Tokens that signal failure by returning false instead of reverting.
        if (tokenCall && ret.length != 0) {
            if (ret.length != 32 || abi.decode(ret, (uint256)) != 1) revert TokenCallReturnedFalse();
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Co-signature
    // ---------------------------------------------------------------------------------------------

    function _verifyCosign(bytes32 digest, bytes calldata cosignature) internal view {
        if (cosignature.length == 0) revert CosignRequired();
        VerifierSlot memory c = _classical;
        if (address(c.verifier) == address(0)) revert CosignerNotConfigured();
        (uint16 cScheme, bytes memory cSig, uint16 pqScheme, bytes memory pqSig) =
            abi.decode(cosignature, (uint16, bytes, uint16, bytes));
        if (cScheme != c.schemeId) revert SchemeMismatch(c.schemeId, cScheme);
        if (!c.verifier.verify(digest, c.publicKey, cSig)) revert InvalidCosignature(false);

        VerifierSlot memory q = _pq;
        if (address(q.verifier) != address(0)) {
            // Hybrid: when a post-quantum verifier is set, both signatures must verify.
            if (pqScheme != q.schemeId) revert SchemeMismatch(q.schemeId, pqScheme);
            if (!q.verifier.verify(digest, q.publicKey, pqSig)) revert InvalidCosignature(true);
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Internal setters (no access control; callers check it)
    // ---------------------------------------------------------------------------------------------

    function _authorizeConfig(bool loosening) internal view {
        if (msg.sender == safe) {
            if (loosening) revert LooseningMustBeScheduled();
            return;
        }
        if (msg.sender == address(this) && _applying) return;
        revert NotSafe();
    }

    function _setTokenPolicy(address token, TokenPolicy memory policy) internal {
        if (token == safe || token == address(this) || (token != address(0) && token == permit2)) {
            revert InvalidConfig();
        }
        if (policy.maxPerTx > policy.dailyCap) revert InvalidConfig();
        _policies[token] = policy;
        emit TokenPolicySet(token, policy);
    }

    function _setAllowlisted(address who, bool allowed) internal {
        if (who == address(0) || who == safe || who == address(this)) revert InvalidConfig();
        isAllowlisted[who] = allowed;
        emit AllowlistSet(who, allowed);
    }

    function _setAllowUnlisted(bool allowed) internal {
        allowUnlistedRecipients = allowed;
        emit UnlistedRecipientsSet(allowed);
    }

    function _setCallPermission(address target, bytes4 selector, uint8 flags) internal {
        if (target == address(0) || target == safe || target == address(this) || target == permit2) {
            revert InvalidConfig();
        }
        if (flags > (CALL_ALLOWED | CALL_COSIGN | CALL_VALUE)) revert InvalidConfig();
        if (_isReservedSelector(selector) || _isDecodedSelector(selector)) revert ReservedSelector(selector);
        if (flags & CALL_ALLOWED == 0) flags = 0;
        callPermission[target][selector] = flags;
        emit CallPermissionSet(target, selector, flags);
    }

    function _setAgent(address agent_) internal {
        if (agent_ == safe || agent_ == address(this)) revert InvalidConfig();
        agent = agent_;
        emit AgentSet(agent_);
    }

    function _setGuardian(address guardian_) internal {
        if (guardian_ == address(this)) revert InvalidConfig();
        guardian = guardian_;
        emit GuardianSet(guardian_);
    }

    function _setFirewall(address firewall_) internal {
        if (firewall_ == safe || firewall_ == address(this)) revert InvalidConfig();
        firewall = firewall_;
        emit FirewallSet(firewall_);
    }

    function _setPermit2(address permit2_) internal {
        if (permit2_ == safe || permit2_ == address(this)) revert InvalidConfig();
        permit2 = permit2_;
        emit Permit2Set(permit2_);
    }

    function _setVerifier(bool postQuantum, ISignatureVerifier verifier, bytes memory publicKey) internal {
        VerifierSlot storage slot = postQuantum ? _pq : _classical;
        uint16 scheme = 0;
        if (address(verifier) != address(0)) {
            scheme = verifier.schemeId();
            if (scheme == 0 || publicKey.length == 0) revert InvalidConfig();
        } else {
            publicKey = "";
        }
        slot.verifier = verifier;
        slot.schemeId = scheme;
        slot.publicKey = publicKey;
        emit VerifierSet(postQuantum, address(verifier), scheme, keccak256(publicKey));
    }

    function _setHeartbeatTimeout(uint32 timeout) internal {
        if (timeout < MIN_HEARTBEAT_TIMEOUT) revert InvalidConfig();
        heartbeatTimeout = timeout;
        emit HeartbeatTimeoutSet(timeout);
    }

    function _setLoosenDelay(uint32 delay) internal {
        if (delay < MIN_LOOSEN_DELAY || delay > MAX_DELAY) revert InvalidConfig();
        loosenDelay = delay;
        emit LoosenDelaySet(delay);
    }

    function _setQueueDelay(uint32 delay) internal {
        if (delay < MIN_QUEUE_DELAY || delay > MAX_DELAY) revert InvalidConfig();
        queueDelay = delay;
        emit QueueDelaySet(delay);
    }

    // ---------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------

    function _lock() internal {
        if (_locked) revert Reentrancy();
        _locked = true;
    }

    function _unlock() internal {
        _locked = false;
    }

    function _callHash(address to, uint256 value, bytes calldata data) internal pure returns (bytes32) {
        return keccak256(abi.encode(to, value, keccak256(data)));
    }

    function _wordAt(bytes calldata data, uint256 offset) internal pure returns (uint256) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint256(bytes32(data[offset:offset + 32])); // safe: the slice is exactly 32 bytes
    }

    /// @dev Strict: the 12 padding bytes must be zero, or the call is unreadable.
    function _addressAt(bytes calldata data, uint256 offset) internal pure returns (address) {
        uint256 word = _wordAt(data, offset);
        if (word >> 160 != 0) revert DirtyAddress();
        // forge-lint: disable-next-line(unsafe-typecast)
        return address(uint160(word)); // safe: the upper 96 bits were just checked to be zero
    }

    function _isDecodedSelector(bytes4 sel) internal pure returns (bool) {
        return sel == TRANSFER || sel == APPROVE || sel == INCREASE_ALLOWANCE || sel == TRANSFER_FROM
            || sel == SET_APPROVAL_FOR_ALL || sel == PERMIT2_APPROVE;
    }

    /// @dev Token-moving selectors that v0.1 does not decode. They are refused on every target and can never
    ///      be given a (target, selector) permission, so a generic permission cannot bypass the caps.
    ///      This list is not exhaustive: a permitted (target, selector) is trusted with what it does.
    function _isReservedSelector(bytes4 sel) internal pure returns (bool) {
        return sel == 0xa457c2d7 // decreaseAllowance(address,uint256)
            || sel == 0x42842e0e // safeTransferFrom(address,address,uint256)
            || sel == 0xb88d4fde // safeTransferFrom(address,address,uint256,bytes)
            || sel == 0xf242432a // safeTransferFrom(address,address,uint256,uint256,bytes)
            || sel == 0x2eb2c2d6 // safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)
            || sel == 0xd505accf // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
            || sel == 0x1296ee62 // transferAndCall(address,uint256)
            || sel == 0x4000aea0 // transferAndCall(address,uint256,bytes)
            || sel == 0xd8fbe994 // transferFromAndCall(address,address,uint256)
            || sel == 0xc1d34b89 // transferFromAndCall(address,address,uint256,bytes)
            || sel == 0x3177029f // approveAndCall(address,uint256)
            || sel == 0xcae9ca51 // approveAndCall(address,uint256,bytes)
            || sel == 0xd73dd623 // increaseApproval(address,uint256)
            || sel == 0x66188463 // decreaseApproval(address,uint256)
            || sel == 0x8fcbaf0c; // permit(address,address,uint256,uint256,bool,uint8,bytes32,bytes32) (DAI)
    }

    function _isConfigSelector(bytes4 sel) internal pure returns (bool) {
        return sel == this.setTokenPolicy.selector || sel == this.setAllowlisted.selector
            || sel == this.setAllowUnlistedRecipients.selector || sel == this.setCallPermission.selector
            || sel == this.setAgent.selector || sel == this.setGuardian.selector || sel == this.setFirewall.selector
            || sel == this.setPermit2.selector || sel == this.setClassicalVerifier.selector
            || sel == this.setPqVerifier.selector || sel == this.setHeartbeatTimeout.selector
            || sel == this.setLoosenDelay.selector || sel == this.setQueueDelay.selector
            || sel == this.lowerLockdown.selector;
    }
}

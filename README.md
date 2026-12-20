# accuard-contracts

**The on-chain guard for Accuard: hard limits an AI agent cannot talk its way past.**

[![CI](https://github.com/accuard-team/accuard-contracts/actions/workflows/ci.yml/badge.svg)](https://github.com/accuard-team/accuard-contracts/actions/workflows/ci.yml)

> **Not audited. Do not use with real funds.** This is v0.1: written, tested, and not yet reviewed
> by anyone outside the team. It has been live on Robinhood Chain mainnet since 2026-12-18
> ([addresses](#mainnet-deployment)). Being deployed does not make it audited.

[Accuard](https://github.com/accuard-team/accuard) is a firewall between an AI agent and its
wallet on Robinhood Chain. The off-chain firewall reads every transaction the agent wants to
send, traces where its recipient and amount came from, simulates it, and decides. That is a
server, and servers get hacked, go down, or have bugs.

This repository is the backstop. It holds the rules in contracts on the chain, where neither the
agent nor a compromised firewall server can change them quickly:

- **`AccuardModule`**, a [Safe](https://safe.global) module. Humans own the Safe. The agent is
  **not** an owner: it can only spend by asking the module, and the module checks every call
  against a policy that only the Safe's owners can set.
- **Two ERC-7710 caveat enforcers** for MetaMask smart accounts (`AccuardLockdownEnforcer`,
  `AccuardCosignEnforcer`), plus the small `LockdownRegistry` they read.

Chain: Robinhood Chain (Arbitrum Nitro L2), mainnet chain ID 4663, testnet 46630. The contracts
are deployed on mainnet only: see [Mainnet deployment](#mainnet-deployment).

## Threat model

What we assume an attacker can do, and what the guard promises in each case.

| Attacker controls                     | What they can do with the guard in place                                                                                                                                                                                                       |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The agent (prompt injection, its key) | Spend only inside the policy: allowlisted tokens, `maxPerTx`, the rolling 24-hour cap, allowlisted spenders, allowlisted or delayed recipients. Large moves need the firewall's co-signature. It cannot touch the Safe, the module or config. |
| The agent **and** the firewall key    | Still bounded by caps, allowlists and the delay queue. The co-signature is a second key, not a way around the caps.                                                                                                                            |
| The firewall server is down           | Nothing breaks open. After `heartbeatTimeout` without a heartbeat, the module acts as if it were in Restricted: allowlisted recipients only.                                                                                                    |
| The owner dashboard or a tricked owner | Tightening is instant, but every loosening waits `loosenDelay` (at least 1 hour) and shows up as an event first, so the firewall, a guardian or another owner can react (raise lockdown, cancel).                                              |
| The Safe's owner keys                 | Everything. The owners can disable the module or move funds directly. The guard protects the owners from the agent, not from themselves.                                                                                                      |
| A guardian                            | Make things stricter (raise lockdown, cancel queued payments). It cannot loosen anything. A hostile guardian can be replaced instantly by the Safe.                                                                                            |

What it does not protect against is listed under [Known limits](#known-limits).

## How it fits together

```mermaid
flowchart LR
    subgraph offchain["Off-chain"]
        A["AI agent<br/>holds the agent key"]
        F["Accuard firewall<br/>holds the co-sign key"]
    end

    subgraph onchain["Robinhood Chain"]
        M["AccuardModule<br/>one clone per Safe"]
        S["Safe<br/>owned by humans"]
        V1["ECDSAVerifier<br/>scheme 1"]
        V2["PQ verifier slot<br/>ML-DSA / Falcon (planned)"]
        T["Tokens, Permit2,<br/>allowed contracts"]
        FAC["AccuardModuleFactory"]
    end

    H["Human owners"]
    G["Guardian"]

    A -- "execute(to, value, data, nonce, deadline, cosig)" --> M
    F -- "co-signature (EIP-712)" --> A
    F -- "heartbeat, raiseLockdown" --> M
    G -- "raiseLockdown, cancelQueued" --> M
    M -- "verify" --> V1
    M -- "verify (if set)" --> V2
    M -- "execTransactionFromModule (CALL only)" --> S
    S --> T
    H -- "owner transactions: config, schedule, cancel" --> S
    S -- "config calls" --> M
    S -- "deployModule" --> FAC
    FAC -- "clone + initialize" --> M
```

One call, step by step:

1. The agent calls `execute`. Only the configured agent key may.
2. Nonce and deadline are checked. The nonce is used up.
3. The effective lockdown level is worked out (stored level, raised to Restricted if the
   heartbeat is stale). Frozen stops here.
4. The calldata is decoded strictly. Calls to the Safe, the module or address zero are refused.
5. Every rule runs: token configured, `maxPerTx`, rolling cap, spender, recipient, contract-call
   permission, level.
6. If an amount is above the token's `cosignAbove`, or the call permission demands it, the
   co-signature is verified (both halves if a post-quantum verifier is set).
7. A first payment above `queueAbove` to an unlisted, unknown address is queued instead of run.
8. Otherwise the spend is recorded and the Safe makes the call, always as a plain CALL.

## Contracts

| Contract                  | Solidity | What it does                                                                                                  |
| ------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| `AccuardModule`           | 0.8.28   | The Safe module: policy, rolling caps, co-sign, delay queue, lockdown levels, dead-man switch, delayed config |
| `AccuardModuleFactory`    | 0.8.28   | Makes one module clone per Safe. The Safe must call it itself, so the clone is bound to the caller            |
| `ECDSAVerifier`           | 0.8.28   | Signature scheme 1 (ECDSA, secp256k1) behind `ISignatureVerifier`. Rejects malleable high-s signatures         |
| `ISignatureVerifier`      | ^0.8.23  | One interface per signature scheme, so schemes can be swapped (crypto agility)                                 |
| `LockdownRegistry`        | 0.8.23   | Lockdown level, guardian, firewall and heartbeat per MetaMask smart account                                    |
| `AccuardLockdownEnforcer` | 0.8.23   | ERC-7710 caveat: the delegation works only while the delegator's level is at or below a limit                  |
| `AccuardCosignEnforcer`   | 0.8.23   | ERC-7710 caveat: executions above a threshold need the firewall's EIP-712 co-signature in the caveat args      |
| `AccuardAgentRegistry`    | 0.8.28   | A public list of agents kept by wallets that hold ACRD. On mainnet: see [Agent registry](#agent-registry)      |

The enforcers use solc 0.8.23 because MetaMask's delegation framework pins it. `foundry.toml`
sets `auto_detect_solc = true` so each file builds with its own pragma.

### Why one clone per Safe

Griffin and similar designs use one shared module for every Safe, keyed by `msg.sender`. We
chose a minimal-proxy clone per Safe (`AccuardModuleFactory`, OpenZeppelin `Clones`):

- **No shared storage.** A bug in key derivation cannot let one Safe's config touch another's.
  `safe` is a single storage value, and every check is a plain comparison against it.
- **One address per Safe and agent.** Events from one module are about one Safe, which keeps
  indexing for the firewall and threat network simple. A Safe can run several agents with
  several clones (different `salt`), each with its own policy.
- **Cheap.** The logic is deployed once; a clone plus its initial config cost about 0.4M gas
  (median in our runs: 437,866 for `deployModule`).
- **Bound to the caller.** `deployModule` uses `msg.sender` as the Safe. Nobody can deploy a
  pre-configured module "for" someone else's Safe; the Safe deploys and enables its own in two
  owner transactions (or one, batched with MultiSend).

## Mainnet deployment

The six shared contracts are on Robinhood Chain mainnet. They were deployed on 2026-12-18, before
any audit. **No Safe has created a module through the factory yet**: the factory had emitted no
`ModuleDeployed` event when we looked on 2026-12-18.

| What     | Value                                                                            |
| -------- | -------------------------------------------------------------------------------- |
| Network  | Robinhood Chain mainnet (Arbitrum Nitro L2)                                      |
| Chain ID | 4663                                                                             |
| RPC      | `https://rpc.mainnet.chain.robinhood.com`                                        |
| Explorer | https://robinhoodchain.blockscout.com                                            |
| Deployed | 2026-12-18, 16:43 UTC, in five transactions                                      |
| Sources  | commit `aa3e067`; nothing in `src/` has changed since                            |
| Script   | `script/DeployMainnet.s.sol`                                                     |
| Version  | `AccuardModule.VERSION()` returns `"0.1.0"`                                      |
| Build    | Foundry 1.8.3; solc 0.8.28 and 0.8.23; optimizer on, 200 runs; EVM `cancun`      |
| Cost     | 7,577,028 gas in total, about 0.00015 of the native gas token at about 0.02 gwei |

| Contract                  | Address                                                                                                                                  | Deploy transaction                                                                                                               | Block     | Gas used         |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | --------- | ---------------- |
| `AccuardModuleFactory`    | [`0x55F353EAAA0ce8c3348A2Ac49e55BD3FEAC3261B`](https://robinhoodchain.blockscout.com/address/0x55F353EAAA0ce8c3348A2Ac49e55BD3FEAC3261B) | [`0xd8868797…0c7f`](https://robinhoodchain.blockscout.com/tx/0xd8868797cd546f56aa004cc2d832b150ef91d855ceef0624df34d2be0a5d0c7f) | 141269958 | 5,561,312        |
| `AccuardModule` (logic)   | [`0x2c69420987d894a94e96683eB16Cd5559071917f`](https://robinhoodchain.blockscout.com/address/0x2c69420987d894a94e96683eB16Cd5559071917f) | [`0xd8868797…0c7f`](https://robinhoodchain.blockscout.com/tx/0xd8868797cd546f56aa004cc2d832b150ef91d855ceef0624df34d2be0a5d0c7f) | 141269958 | in the factory's |
| `ECDSAVerifier`           | [`0xEaB4738Cf7c1a1d0feEa02007452423f58dBaD38`](https://robinhoodchain.blockscout.com/address/0xEaB4738Cf7c1a1d0feEa02007452423f58dBaD38) | [`0xb2513761…349d`](https://robinhoodchain.blockscout.com/tx/0xb2513761845c3c1a0c5629660fff0b97ade53d30ba8965828d3ce568ab6f349d) | 141269980 | 242,064          |
| `LockdownRegistry`        | [`0x17dc3B96a99B92Ec11CAd3178D292bEaC997b98F`](https://robinhoodchain.blockscout.com/address/0x17dc3B96a99B92Ec11CAd3178D292bEaC997b98F) | [`0x0854a642…7f83`](https://robinhoodchain.blockscout.com/tx/0x0854a642846d425b5dff2a2cb632898b2be1dbfc7e54a75504c910b5e0377f83) | 141270019 | 508,023          |
| `AccuardLockdownEnforcer` | [`0xEE858F17d2D3953c151eC18Ae8f56ba810078065`](https://robinhoodchain.blockscout.com/address/0xEE858F17d2D3953c151eC18Ae8f56ba810078065) | [`0x44bdcd02…9940`](https://robinhoodchain.blockscout.com/tx/0x44bdcd021d335b22f29dbd4037d8096acec2ab43f2b396603ca10b2f31519940) | 141270057 | 457,877          |
| `AccuardCosignEnforcer`   | [`0x5D39fABa7Cf65EE54896891605e8F4C0022C9B67`](https://robinhoodchain.blockscout.com/address/0x5D39fABa7Cf65EE54896891605e8F4C0022C9B67) | [`0xefa5da1c…f971`](https://robinhoodchain.blockscout.com/tx/0xefa5da1cf019e3589cc02ff55fd933832f1af0dc8120d545bdda0376a3f7f971) | 141270076 | 807,752          |

The module logic contract is created by the factory's constructor, so it shares the factory's
transaction. It is locked: it cannot be initialised or used directly. Each Safe gets its own
45-byte clone of it from the factory.

None of the six has an owner, an admin key or an upgrade path of its own, and the deployer has no
role in them. A module clone answers only to its Safe. That also means a fix cannot be patched in:
it needs a new factory and new modules at new addresses, and this table will change.

### What was checked on mainnet

All of this was read from the RPC above on 2026-12-18. It is our own check, not an audit.

- **The code is the code in this repository.** All six addresses hold code, and
  `factory.implementation()` returns the logic address in the table. The runtime bytecode on chain
  was compared with a local build: `LockdownRegistry` and both enforcers are identical byte for
  byte. The factory, the module logic and `ECDSAVerifier` differ only in the compiler's metadata
  hash at the very end, plus the addresses the constructors fill in.
- **Cancun opcodes work.** The module needs `TSTORE`/`TLOAD` (EIP-1153) and may use `MCOPY`. An
  `eth_call` probe ran both on mainnet. `ArbSys.arbOSVersion()` returns 116, which is ArbOS 61
  (Nitro reports the version plus 55).
- **The contracts the guard works with are there**, at their usual addresses:

  | Contract                                  | Address on Robinhood Chain mainnet           | What we saw                                                      |
  | ----------------------------------------- | -------------------------------------------- | ---------------------------------------------------------------- |
  | Safe 1.5.0 `Safe`                         | `0xFf51A5898e281Db6DfC7855790607438dF2ca44b` | `VERSION()` returns `"1.5.0"`                                    |
  | Safe 1.5.0 `SafeL2`                       | `0xEdd160fEBBD92E350D4D398fb636302fccd67C7e` | `VERSION()` returns `"1.5.0"`                                    |
  | Safe 1.5.0 `SafeProxyFactory`             | `0x14F2982D601c9458F93bd70B218933A6f8165e7b` | has code                                                         |
  | Safe 1.5.0 `MultiSend`                    | `0x218543288004CD07832472D464648173c77D7eB7` | has code                                                         |
  | Safe 1.5.0 `MultiSendCallOnly`            | `0xA83c336B20401Af773B6219BA5027174338D1836` | has code                                                         |
  | Safe 1.5.0 `CompatibilityFallbackHandler` | `0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4` | has code                                                         |
  | Safe 1.4.1 `Safe`                         | `0x41675C099F32341bf84BFc5382aF534df5C7461a` | `VERSION()` returns `"1.4.1"`                                    |
  | Safe 1.4.1 `SafeL2`                       | `0x29fcB43b46531BcA003ddC8FCB67FFE91900C762` | `VERSION()` returns `"1.4.1"`                                    |
  | Safe 1.4.1 `SafeProxyFactory`             | `0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67` | has code                                                         |
  | Uniswap Permit2                           | `0x000000000022D473030F116dDEE9F6B43aC78BA3` | has code, answers `DOMAIN_SEPARATOR()`                           |
  | MetaMask `DelegationManager`              | `0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3` | `NAME()` and `VERSION()` return `"DelegationManager"`, `"1.3.0"` |

  We checked that code exists and, where shown, what it reports. We did not compare that code
  with the upstream releases. Our tests run against Safe 1.5.0; the module only needs
  `execTransactionFromModuleReturnData`, which Safe 1.4.1 also has, but no test runs against
  1.4.1.

### Not done yet

- **No audit.** There is an [internal review](docs/internal-review-2026-12-18.md) of the deployed
  code. It is not an independent audit.
- **The source match is partial, not exact.** All six contracts were verified on
  [Sourcify](https://sourcify.dev) on 2026-12-20, and Blockscout shows each one as verified with
  its source code (open an address above and choose the Contract tab). The runtime and creation
  code match a build of commit `aa3e067`; the metadata hash at the end of the bytecode differs,
  so both services call it a partial match. The check below compares the code yourself.
- **No module has been created or used on mainnet.** The opt-in fork test runs against Robinhood
  Chain Testnet, not mainnet.
- **Nothing is deployed on testnet.** Mainnet went first.

### Check it yourself

```bash
RPC=https://rpc.mainnet.chain.robinhood.com
FACTORY=0x55F353EAAA0ce8c3348A2Ac49e55BD3FEAC3261B

cast chain-id --rpc-url $RPC                                      # 4663
cast call $FACTORY "implementation()(address)" --rpc-url $RPC     # 0x2c69...917f
cast call 0x2c69420987d894a94e96683eB16Cd5559071917f "VERSION()(string)" --rpc-url $RPC   # "0.1.0"

# Compare the code on chain with your own build of commit aa3e067
git checkout aa3e067 && ./install-libs.sh && forge build
cast code 0x17dc3B96a99B92Ec11CAd3178D292bEaC997b98F --rpc-url $RPC
forge inspect LockdownRegistry deployedBytecode
```

### Using the mainnet contracts

A Safe on chain 4663 follows [Quick start](#quick-start) with the addresses above:

1. The Safe calls `deployModule(params, salt)` on the factory at
   `0x55F353EAAA0ce8c3348A2Ac49e55BD3FEAC3261B`. In `params`, `classicalVerifier` is the
   `ECDSAVerifier` at `0xEaB4738Cf7c1a1d0feEa02007452423f58dBaD38`, and `permit2` is the Permit2
   address above, or `address(0)` to close every Permit2 path.
2. The Safe calls its own `enableModule` with the address `predictModule(safe, salt)` returns.

MetaMask smart accounts use `LockdownRegistry` and the two enforcers directly; nothing is deployed
per account.

The contracts are not audited. Do not put real funds behind them.

## The rules

Everything is deny-by-default. Amounts are in the token's smallest unit; `address(0)` is the
native coin.

### Per-token limits

Each token has a `TokenPolicy`: `maxPerTx`, `dailyCap`, `cosignAbove`, `queueAbove`. A token
whose `maxPerTx` or `dailyCap` is zero is not configured, and nothing moves it.

| Rule          | Detail                                                                                                                                                                                                            |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `maxPerTx`    | One call may not move or approve more than this.                                                                                                                                                                  |
| Rolling cap   | The sum over the trailing 24 hours may not pass `dailyCap`. A spend at time t counts while `now - t <= 24h`, so any closed 24-hour interval holds at most one cap. There is no midnight reset to exploit.          |
| Approvals     | `approve`, `increaseAllowance` and Permit2 `approve` count against `maxPerTx` and the cap, like a transfer. Whatever a spender later pulls was already paid for.                                                    |
| Unlimited     | Any approval of 2^128 or more is refused (`type(uint256).max`, Permit2's `type(uint160).max`). `setApprovalForAll` is refused on every target and can never be permitted.                                           |
| Revocations   | `approve(spender, 0)` on a configured token is always allowed (except in Frozen) and takes no cap.                                                                                                                                      |
| Allowance build-up | `increaseAllowance` adds to what is already there, so the module reads the current allowance and refuses the call if the result would pass `maxPerTx` or reach 2^128. An unused allowance to one spender cannot pile up over several days (several spenders can: see Known limits). |

The window is a queue of spend records per token with a running total. Each call removes up to
32 expired records (`MAX_PRUNE`); anything left over is still counted, so the cap can read high
but never low. `prune(token, maxSteps)` lets anyone clear the rest.

### What the module can read

| Call                                                                    | How it is treated                                                                                                         |
| ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Empty calldata, value > 0                                               | Native payment to `to`: native limits and recipient rules                                                                 |
| `transfer(address,uint256)`                                             | Token payment: token limits and recipient rules                                                                           |
| `transferFrom(address,address,uint256)`                                 | Token payment to the second address, whoever `from` is: token limits and recipient rules                                  |
| `approve(address,uint256)`, `increaseAllowance(address,uint256)`        | Approval: unlimited check, spender must be allowlisted, token limits                                                      |
| Permit2 `approve(address,address,uint160,uint48)` on the Permit2 address | Approval of the named token: same as above. Every other Permit2 function is refused                                      |
| `setApprovalForAll`                                                     | Always refused                                                                                                            |
| NFT and other token-moving selectors (see `_isReservedSelector`)       | Always refused, and can never be permitted, so a generic permission cannot route around the caps                          |
| Anything else                                                           | Refused unless the Safe granted that exact (target, selector). It may carry native value only if the permission has `CALL_VALUE`; that value counts against the native limits |

Decoding is strict: wrong length, extra bytes, or dirty address padding make a call unreadable,
and unreadable calls are refused. Value sent with a token call is refused. Calls to the Safe
itself, to the module, or to address zero are refused. The module only ever asks the Safe for a
CALL (operation 0); there is no parameter for DELEGATECALL. Tokens that return `false` instead
of reverting are caught.

### Recipients and spenders

- **Allowlist.** One list for both trusted recipients and trusted spenders. Spenders must
  always be on it.
- **Unlisted recipients** are refused unless the Safe set `allowUnlistedRecipients`. If it did,
  a payment to an address that is neither allowlisted nor known goes through only if it is at or
  below the token's `queueAbove`; above that it is queued (next section).
- **Known recipients.** An address becomes known, for one token, only when a queued payment of
  that token to it has served its delay and been executed. Small payments do not make an address
  known, so "pay 1 USDC first, then the rest" still hits the queue, and being known for a cheap
  token does not let a payment of another token skip the queue. The Safe can undo it at once with
  `forgetRecipient(address, token)`.

### Delay queue

A first payment above `queueAbove` to an unlisted, unknown address does not run. It is stored
with its call hash, and `PaymentQueued` is emitted. After `queueDelay` (at least 10 minutes)
the agent can run it with `executeQueued` for up to 3 days (`QUEUE_GRACE`). The Safe or the
guardian can cancel it at any time. When it runs, every rule except the queue and the
co-signature (checked when it was queued) is checked again against the policy and level of that
moment. If the payment needs a co-signature now (for example because Cautious halved
`cosignAbove`) and it was not co-signed when queued, it cannot run; the queue entry records
whether it was co-signed.

```mermaid
stateDiagram-v2
    [*] --> Queued: execute: first payment above queueAbove
    Queued --> Waiting: before queueDelay
    Waiting --> Ready: queueDelay passed
    Ready --> Executed: agent calls executeQueued and all rules pass
    Ready --> Ready: rules fail now (cap, level): reverts, entry stays
    Queued --> Cancelled: Safe or guardian cancels
    Waiting --> Cancelled: Safe or guardian cancels
    Ready --> Cancelled: Safe or guardian cancels
    Ready --> Expired: QUEUE_GRACE (3 days) passed
    Executed --> [*]
    Cancelled --> [*]
    Expired --> [*]
```

### Firewall co-signature

Above `cosignAbove`, or for a call permission flagged `CALL_COSIGN`, `execute` needs a
co-signature from the firewall over this EIP-712 struct:

```text
Cosign(address safe, address to, uint256 value, bytes32 dataHash,
       uint256 nonce, uint256 deadline, uint256 chainId)
domain: name "AccuardModule", version "1", chainId, verifyingContract = the module clone
```

The chain ID is in both the struct and the domain; the module address is in the domain. The
nonce is the module's sequential nonce, so a co-signature works once, and the Safe can kill all
outstanding ones with `bumpNonce()`.

The signature argument is an envelope: `abi.encode(uint16 classicalScheme, bytes classicalSig,
uint16 pqScheme, bytes pqSig)`. Each half names its scheme, and the module checks the scheme ID
against the verifier configured for that slot.

**Hybrid, crypto-agile.** Each slot holds an `ISignatureVerifier` and a public key:

| Scheme ID | Scheme                       | State in v0.1                                    |
| --------- | ---------------------------- | ------------------------------------------------ |
| 1         | ECDSA, secp256k1             | Implemented: `ECDSAVerifier`                     |
| 2         | ML-DSA-44 (FIPS 204)         | Reserved. Tests use a mock behind the interface |
| 3         | ML-DSA-65                    | Reserved                                         |
| 4         | Falcon-512 / FN-DSA          | Reserved                                         |

If a post-quantum verifier is set, **both** signatures must verify. If one scheme is broken, the
other still holds.

**There is no real post-quantum verifier in this repository.** `MockPQVerifier` in `test/` is a
stand-in that only proves the wiring. The next step is to put a real ML-DSA verifier behind
`ISignatureVerifier`: either ZKNox's ETHDILITHIUM in Solidity, or an Arbitrum Stylus verifier.
Self-reported figures collected in the Accuard build plan put pure-EVM ML-DSA-44 at 1.2M to
13.5M gas per verification and Stylus at about 110k. These are other projects' claims, not our
measurements. Whether Stylus is enabled on Robinhood Chain has not been confirmed.

### Lockdown levels

| Level      | Effect                                                                                                |
| ---------- | ----------------------------------------------------------------------------------------------------- |
| Normal     | The policy as configured                                                                              |
| Cautious   | `maxPerTx`, `dailyCap`, `cosignAbove` and `queueAbove` halved                                         |
| Restricted | Allowlisted recipients only. No approvals (revocations still allowed), no contract calls, no new queue entries, queued payments to unlisted addresses cannot run |
| Frozen     | Nothing runs                                                                                          |

The Safe, the guardian and the firewall can raise the level at once. Only the Safe can lower it,
and lowering is a loosening, so it goes through the delayed path.

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> Cautious: raise (Safe, guardian, firewall)
    Normal --> Restricted: raise, or heartbeat stale
    Normal --> Frozen: raise
    Cautious --> Restricted: raise, or heartbeat stale
    Cautious --> Frozen: raise
    Restricted --> Frozen: raise
    Frozen --> Restricted: Safe: scheduled lower, after loosenDelay
    Frozen --> Cautious: Safe: scheduled lower, after loosenDelay
    Frozen --> Normal: Safe: scheduled lower, after loosenDelay
    Restricted --> Cautious: Safe: scheduled lower, after loosenDelay
    Restricted --> Normal: Safe: scheduled lower, or fresh heartbeat if only the dead-man switch raised it
    Cautious --> Normal: Safe: scheduled lower, after loosenDelay```

### Dead-man switch

The firewall calls `heartbeat()`. While a firewall address is configured, a valid co-signature on
an executed or queued call also counts, but only after that call has passed its checks at the old
level, so a co-signature never helps its own call past the switch. If the last heartbeat is older than `heartbeatTimeout` (at least 5
minutes), the effective level is at least Restricted. The stored level does not change; a fresh
heartbeat ends it. With no firewall configured there are no heartbeats, so the switch trips and
stays tripped: fail closed.

### Delayed loosening

Every config setter is called by the Safe. The setter decides whether the change tightens or
loosens:

| Setter                        | Instant when                                          | Delayed when                                                       |
| ----------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------ |
| `setTokenPolicy`              | no field goes up                                      | any of `maxPerTx`, `dailyCap`, `cosignAbove`, `queueAbove` goes up |
| `setAllowlisted`              | removing                                              | adding                                                             |
| `setAllowUnlistedRecipients`  | turning off                                           | turning on                                                         |
| `setCallPermission`           | removing, or adding the co-sign flag                  | adding, dropping the co-sign flag, or adding `CALL_VALUE`          |
| `setAgent`                    | setting to zero (disables the agent)                  | any new agent                                                      |
| `setFirewall`                 | setting to zero                                       | any new firewall                                                   |
| `setPermit2`                  | setting to zero                                       | any new address                                                    |
| `setClassicalVerifier`        | removing (all co-signed moves then stop)              | adding or replacing                                                |
| `setPqVerifier`               | adding where there was none                           | replacing or removing                                              |
| `setHeartbeatTimeout`         | shorter                                               | longer                                                             |
| `setLoosenDelay`              | longer (max 30 days)                                  | shorter (min 1 hour)                                               |
| `setQueueDelay`               | longer (max 30 days)                                  | shorter (min 10 minutes)                                           |
| `lowerLockdown`               | never                                                 | always                                                             |
| `setGuardian`                 | always, removal included (see below)                  | never                                                              |

A loosening called directly reverts with `LooseningMustBeScheduled`. The Safe calls
`scheduleChange(call)` instead; after `loosenDelay`, the Safe applies it with
`applyChange(call, salt)` within 7 days (`CHANGE_GRACE`). Applying is a second, deliberate owner
action, so nobody else can push a stale loosening through in the middle of an incident. The Safe
can `cancelChange(id)` before then. The module applies the change by calling itself, with a
transient flag that only `applyChange` sets.

`lowerLockdown(from, to)` names the level it expects to lower from. If the firewall or guardian
raised the level after the lowering was scheduled, applying it reverts with `LockdownChanged`, so
a lowering scheduled before an incident cannot undo a freeze raised during it.

`setGuardian` is instant even when it removes the guardian. That does weaken oversight, but a
hostile guardian (freezing again and again, cancelling every queued payment) has to be removable
at once; if removal were delayed it could grief for the whole delay. The Safe and the firewall can
still raise the level without a guardian.

**What the delay cannot stop:** the Safe's owners can disable the module, change owners, or move
funds with an ordinary Safe transaction at any moment. If the payment needs a co-signature now (for example because Cautious halved
`cosignAbove`) and it was not co-signed when queued, it cannot run; the queue entry records
whether it was co-signed. The module cannot and should not block
that. The delay protects against a hurried, tricked or compromised _dashboard_ asking owners to
loosen limits right now; it gives the firewall, the guardian and the other owners time to see
the `ChangeScheduled` event and react. It is not protection against a compromised owner key.

### Events

Every state change emits an event for the firewall and the threat network to index:
`Executed`, `Spent`, `RecipientKnown`, `PaymentQueued`, `QueuedPaymentExecuted`,
`QueuedPaymentCancelled`, `RecipientForgotten`, `LockdownRaised`, `LockdownLowered`, `Heartbeat`, `ChangeScheduled`,
`ChangeApplied`, `ChangeCancelled`, one event per setter, `NonceBumped`, `Initialized`. Refused
calls revert with a named custom error (`MaxPerTxExceeded`, `DailyCapExceeded`,
`UnlimitedApproval`, `RecipientNotAllowlisted`, `CosignRequired`, `LooseningMustBeScheduled`,
and so on) and leave no event; the firewall sees them as failed transactions.

## ERC-7710 enforcers (MetaMask smart accounts)

For an agent that holds a MetaMask delegation instead of a Safe module, add these caveats:

- **`AccuardLockdownEnforcer`**, terms `abi.encodePacked(address registry, uint8 maxLevel)`.
  Reverts unless the delegator's effective level in `LockdownRegistry` is at most `maxLevel`
  (0 to 2; Frozen always blocks). It also refuses any execution, single or inside a batch,
  that targets the registry or the delegator account itself, so a delegate cannot lower its
  delegator's level directly or through the account's self-call functions (upgrades, signer
  changes, nested redemptions). Delegatecall modes are refused. Put it on the root delegation:
  in a re-delegation chain each hop has its own delegator.
- **`AccuardCosignEnforcer`**, terms `abi.encodePacked(address signer, uint256 threshold)`,
  args `abi.encode(uint256 deadline, bytes32 salt, bytes signature)`. If the execution's amount
  is above the threshold, the firewall's EIP-712 signature over
  `DelegationCosign(delegator, redeemer, target, value, dataHash, delegationHash, salt, deadline)`
  is required. Each signature works once per DelegationManager. Calldata it cannot read counts as
  unbounded and always needs a signature.
- **`LockdownRegistry`**: the delegator sets its guardian, firewall and optional heartbeat
  timeout. The delegator, guardian or firewall can raise; only the delegator can lower. In v0.1
  lowering here is instant (the module's version is delayed).

For plain caps and allowlists, use MetaMask's existing enforcers rather than anything new from
us: `ERC20TransferAmountEnforcer`, `ERC20PeriodTransferEnforcer`,
`NativeTokenPeriodTransferEnforcer`, `AllowedTargetsEnforcer`, `AllowedMethodsEnforcer`,
`ValueLteEnforcer`, `TimestampEnforcer`, `LimitedCallsEnforcer`. Pair `AccuardCosignEnforcer`
with `AllowedTargetsEnforcer` on one token per delegation, because its threshold is a single
number for both native value and token amounts.

## Agent registry

`AccuardAgentRegistry` is where the Accuard token, ACRD, is read on chain. It is separate from
the guard above: the module and the enforcers never read the token, and holding ACRD changes
nothing about what they allow.

> **On mainnet, and not audited.** Deployed on 2026-12-20. Nobody has listed an agent in it yet.

| What               | Value                                                                                                                                    |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------- |
| Address            | [`0x7D349B89687c6C7e383122f7f2557350cD9bC0F9`](https://robinhoodchain.blockscout.com/address/0x7D349B89687c6C7e383122f7f2557350cD9bC0F9) |
| Deploy transaction | [`0x2035ea85…3141`](https://robinhoodchain.blockscout.com/tx/0x2035ea85ce21de0a10b4f921f181e9b9c598f3af3e1d64ed07322bdd68823141)         |
| Block, time        | 142701718, 2026-12-20 15:56 UTC                                                                                                          |
| Gas used           | 823,658                                                                                                                                  |
| Sources            | commit `9506b39`, `script/DeployAgentRegistry.s.sol`; verified on Sourcify                                                               |
| `token()`          | `0x11a467d7e1a7d101aD25e42ca92239DC1878d01a` (ACRD)                                                                                      |
| `minBalance()`     | `10000000000000000000000` (10,000 ACRD)                                                                                                  |

Check it yourself:

```bash
RPC=https://rpc.mainnet.chain.robinhood.com
REGISTRY=0x7D349B89687c6C7e383122f7f2557350cD9bC0F9
cast call $REGISTRY "token()(address)" --rpc-url $RPC          # the ACRD token
cast call $REGISTRY "minBalance()(uint256)" --rpc-url $RPC     # 10000000000000000000000
cast call $REGISTRY "holds(address)(bool)" <wallet> --rpc-url $RPC
```

A wallet that holds at least 10,000 ACRD
([`0x11a467d7e1a7d101aD25e42ca92239DC1878d01a`](https://robinhoodchain.blockscout.com/token/0x11a467d7e1a7d101ad25e42ca92239dc1878d01a)
on Robinhood Chain mainnet) may list up to five agent addresses, each with a short URI.

| Call                                | Who                          | What it does                                                          |
| ----------------------------------- | ---------------------------- | --------------------------------------------------------------------- |
| `list(agent, uri)`                  | A wallet holding the minimum | Lists `agent` under the caller. At most 5 per wallet, URI up to 256 B |
| `update(agent, uri)`                | The same, still holding      | Changes the URI of the caller's own listing                           |
| `unlist(agent)`                     | The listing's owner, always  | Removes the caller's own listing, whatever the caller holds           |
| `isListed(owner, agent)`            | Anyone (view)                | True when the listing exists **and** the owner holds enough right now |
| `holds(owner)`                      | Anyone (view)                | True when `token.balanceOf(owner) >= minBalance`                      |
| `listing(owner, agent)`, `agentsOf` | Anyone (view)                | What an owner wrote, whether or not it still counts                   |

What it promises, and what it does not:

- **Nothing is paid, staked or locked.** The registry never holds a token and asks for no
  approval. Listing costs gas only.
- **A listing follows the balance.** `isListed` reads `balanceOf` on every call. A listing lapses
  the moment its owner holds too little and counts again when they hold enough.
- **Borrowed tokens do not last.** A wallet that borrows ACRD for one transaction can write a
  listing, but `isListed` is false as soon as the tokens are gone.
- **Nobody runs it.** No owner, no admin, no upgrade path. The token and the minimum are fixed at
  deployment (`token`, `minBalance`), so anyone can read them from the explorer.
- **A listing is the owner's statement, not a review.** The registry does not inspect an agent,
  and being listed says nothing about whether an agent is safe. Listings are kept per owner, so
  listing someone else's agent takes nothing from its real owner.

How it was deployed (mainnet only; the script refuses any other chain and any token that is not
ACRD):

```bash
forge script script/DeployAgentRegistry.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com \
  --account <keystore-name> --broadcast
````

Without `--broadcast` it is a dry run. The tests are in `test/AgentRegistry.t.sol`.

## Quick start

Requirements: [Foundry](https://getfoundry.sh) 1.8.3.

```bash
./install-libs.sh        # pinned libraries into lib/ (gitignored)
forge build
forge test
```

`install-libs.sh` pins: forge-std v1.18.0, OpenZeppelin Contracts v5.7.0, Safe Smart Account
v1.5.0, MetaMask Delegation Framework v1.3.0, Uniswap Permit2 at
`a9f1e5cd88aa4899b027861837498353857a1f50`.

Setting up a Safe (two owner transactions, or one MultiSend):

1. The Safe calls `AccuardModuleFactory.deployModule(params, salt)`. `params` sets the agent,
   guardian, firewall, verifiers, delays, tokens, allowlist and call permissions.
2. The Safe calls its own `enableModule(factory.predictModule(safe, salt))`.

The agent then calls `module.execute(to, value, data, module.nonce(), deadline, cosig)`.

### Tests

```bash
forge test                               # everything (fork test skips itself)
forge test --mc AccuardModuleTest -vv    # rules and attack cases
forge test --mc WindowInvariantTest -vv  # invariant: never more than the cap in any 24h
forge test --mc GasTest                  # writes snapshots/GasTest.json
forge test --gas-report
ACCUARD_FORK_TEST=1 forge test --mc RobinhoodTestnetForkTest -vv   # needs network
```

Tests deploy real Safe v1.5.0 contracts (`SafeL2` singleton plus `SafeProxyFactory`), a real
Permit2, and the module through the factory, enabled by owner transactions.

| Suite                    | Covers                                                                                                                                                                                                                                                 |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AccuardModuleTest`      | Every rule both ways. Attacks: drain to a new address, drain in small payments, small-then-big queue bypass, allowance build-up with `increaseAllowance`, value on a contract call without `CALL_VALUE`, unlimited approve, `setApprovalForAll`, `transferFrom` pulling, Permit2 unlimited and attacker approvals, calls to the Safe and module, delegatecall, replay, expired deadline, malformed calldata |
| `CosignTest`             | Threshold, wrong signer, different call, replay under a new nonce, wrong chain, chain ID change, expired, `bumpNonce`, high-s malleability, scheme mismatch, hybrid PQ both ways                                                                         |
| `WindowTest`             | Midnight double spend, window edges, sliding expiry, approvals sharing the cap, prune bound; fuzz: `maxPerTx`, rolling cap, Cautious halving                                                                                                          |
| `QueueTest`              | Queue, known status per token, `forgetRecipient`, co-signature needed at execution after the threshold dropped, too early, after delay, twice, mismatched call, expiry, cancel by Safe (direct and through a real Safe transaction) and guardian, not by agent, Restricted after queueing, cap at execution                                                     |
| `LockdownTest`           | Raise and lower permissions, lowering by non-owners, a stale scheduled lowering cannot undo a later freeze, no co-sign heartbeat without a firewall, Cautious, Restricted, Frozen, stale heartbeat, heartbeat restore, co-sign as heartbeat                                                                                                            |
| `LooseningTest`          | Tightening instant, every loosening refused when direct, schedule, apply early and on time, apply only by the Safe, cancel, expiry, only config calls                                                                                                                         |
| `WindowInvariantTest`    | Invariant with a hostile handler holding both the agent and firewall keys: no closed 24h interval holds more than the cap; tokens leaving the Safe never exceed what the module recorded                                                             |
| `FactoryTest`            | Binding to the calling Safe, re-initialisation, implementation locked, bad params                                                                                                                                                                     |
| `LockdownEnforcerTest`, `CosignEnforcerTest` | Both enforcers and the registry, including the registry-call and delegator self-call attacks in single and batch mode                                                                                                                                |
| `DeployScriptTest`       | The deploy script refuses every chain but 46630                                                                                                                                                                                                       |
| `RobinhoodTestnetForkTest` | Full setup and two payments on a fork of Robinhood Chain Testnet (opt-in)                                                                                                                                                                           |

### Gas

From `forge test --mc GasTest` (Foundry 1.8.3, optimizer 200 runs, EVM cancun). Each number is
the whole call to the module, including the Safe's `execTransactionFromModuleReturnData` and the
token call, with cold storage as in a real transaction. Not included: the 21,000 base cost and
calldata. On an L2, the L1 data fee comes on top.

| Path                                          | Gas     |
| --------------------------------------------- | ------- |
| `execute`: native transfer                    | 111,078 |
| `execute`: ERC-20 transfer                    | 121,621 |
| `execute`: ERC-20 transfer, ECDSA co-sign     | 150,023 |
| `execute`: ERC-20 transfer, ECDSA + mock PQ   | 157,469 |
| `execute`: ERC-20 approve                     | 133,332 |
| `execute`: Permit2 approve                    | 135,720 |
| `execute`: permitted contract call            | 89,408  |
| `execute`: first payment to unlisted address  | 144,056 |
| `execute`: queue a first payment              | 131,616 |
| `executeQueued`                               | 160,677 |

The mock PQ row measures the hybrid plumbing only. A real ML-DSA verifier would add its own cost
(see the co-signature section).

## Deployment notes

- `script/DeployTestnet.s.sol` deploys the factory (and with it the module implementation), the
  ECDSA verifier, the registry and both enforcers. It refuses any chain ID but 46630. It writes no
  address files. Dry run without `--broadcast`:

  ```bash
  forge script script/DeployTestnet.s.sol --rpc-url https://rpc.testnet.chain.robinhood.com
  ```

- A dry run against the testnet RPC (simulation, no broadcast) completed on 2026-12-15 with an
  estimated 9.5M gas for all six contracts.
- `script/DeployMainnet.s.sol` is the same script for Robinhood Chain mainnet. It refuses any chain
  ID but 4663 and also writes no address files. It ran with `--broadcast` on 2026-12-18; the
  result is under [Mainnet deployment](#mainnet-deployment). Dry run without `--broadcast`:

  ```bash
  forge script script/DeployMainnet.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com
  ```

- The mainnet deployment used 7,577,028 gas for all six contracts, against the 9.5M estimated by
  the testnet dry run.
- The module uses transient storage (`TSTORE`/`TLOAD`, EIP-1153) for its reentrancy lock and the
  apply-change flag, and `MCOPY` may be emitted for EVM cancun. Robinhood Chain mainnet runs both
  (checked on 2026-12-18, ArbOS 61). Testnet was not checked.
- Permit2's canonical address (`0x000000000022D473030F116dDEE9F6B43aC78BA3`) is set per module,
  not hard-coded. Permit2 is deployed there on mainnet. With `permit2 = address(0)` every Permit2
  path is closed.
- Safe v1.5.0 and v1.4.1 are deployed on mainnet at their canonical addresses, listed under
  [Mainnet deployment](#mainnet-deployment). The module only needs
  `execTransactionFromModuleReturnData`.
- The module implementation is 22,954 bytes (limit 24,576). A clone is 45 bytes.

## Known limits

Honest list, most important first.

An internal review of the deployed code is in
[docs/internal-review-2026-12-18.md](docs/internal-review-2026-12-18.md). It is not an independent audit.

- **Not audited.** Do not use with real funds.
- **The Safe owners are the root of trust.** They can disable the module, add owners or drain
  the Safe without the module. Removing or disabling the module is a Safe action no module can
  block.
- **Permitted contract calls are trusted.** If the Safe permits `(router, swap)`, the module
  does not read the swap's recipient or minimum output. It caps only native value sent with the
  call, and the router can only pull what earlier (capped) approvals allow. Permit as little as
  possible, use `CALL_COSIGN` for anything that moves value, and keep routers off the allowlist
  unless you mean it.
- **The reserved-selector list is not exhaustive.** A permitted selector on a token contract
  that moves tokens in a way we did not list (a custom `burnFrom`, a bridge `send`) bypasses the
  caps. The decoded token selectors cannot be permitted at all.
- **NFTs are not supported.** `setApprovalForAll` and the ERC-721/1155 transfer selectors are
  always refused. `transferFrom(address,address,uint256)` on an NFT contract that the Safe
  configured as a token would treat the token ID as an amount; do not configure NFT contracts.
- **Limits are per token, in token units.** There is no price feed and no cross-token dollar
  limit. A drain spread across many configured tokens can take each token's cap.
- **Approvals count when granted, not when used.** Re-approving the same spender counts twice
  (fail safe). Allowances granted before the module was enabled are not tracked at all: revoke
  them before handing the Safe to an agent.
- **Thresholds are per call.** Splitting a payment into pieces at or below `cosignAbove` or
  `queueAbove` avoids the co-signature and the queue, up to `maxPerTx` and the daily cap. The caps
  are the hard limit; the thresholds decide which moves get extra scrutiny.
- **Each allowlisted spender can hold up to `maxPerTx`.** An allowance is checked when granted
  (and `increaseAllowance` against the result), but several allowlisted spenders each holding
  an unused allowance add up. Keep the spender list short.
- **Lockdown does not reach allowances already granted.** An ERC-20 or Permit2 allowance the
  agent granted earlier stays usable by the spender in Restricted and Frozen, after the spender
  leaves the allowlist, and after the token's policy is removed. Revoke them from the Safe in an
  incident. Once a token's policy is removed, the agent can no longer revoke for it.
- **One allowlist for recipients and spenders.** An address allowlisted to be paid can also be
  given an approval, and an allowlisted router can be paid directly.
- **Roles are not checked against each other.** The module accepts the same address as agent
  and firewall; the agent could then send the heartbeat itself. Use separate keys.
- **`transferFrom` from another address** that approved the Safe is treated as a spend of the
  Safe's cap and checked as a payment to the recipient. The module does not check `from`.
- **Fee-on-transfer and rebasing tokens** are counted by the amount in the calldata, not by
  balance change.
- **A co-signed queued payment is not co-signed again at execution.** It is bound to its exact
  call, but if the firewall later changes its mind it must ask the Safe or guardian to cancel it.
- **Known status lasts** until the Safe calls `forgetRecipient` or turns off unlisted recipients.
- **The guardian and the firewall can grief.** Either can raise to Frozen repeatedly. The Safe
  can replace the guardian instantly and remove the firewall instantly (which trips the dead-man
  switch). Lowering takes `loosenDelay`.
- **Timestamps.** Delays and the window use `block.timestamp`. On Arbitrum Nitro the sequencer
  sets it within bounds; seconds of drift are small next to hour-long delays.
- **Window pruning is bounded.** More than 32 expired records in one call leave the rest counted
  until someone calls `prune`. This only makes the cap stricter.
- **ERC-7710 tests call the hooks directly**, as MetaMask's own unit tests do, with the test
  contract playing the DelegationManager. A full redemption through `DelegationManager` and a
  DeleGator account is not tested in v0.1: MetaMask's sources pin solc 0.8.23 while OpenZeppelin
  5.7 needs 0.8.24 for some files they import, so it needs a remapping context of its own.
- **`AccuardCosignEnforcer` is ECDSA only.** The hybrid PQ path exists only in the module.
- **`LockdownRegistry` lowering is instant**, unlike the module's.
- **No real post-quantum verifier.** See the co-signature section.
- **Gas numbers are from tests, not from Robinhood Chain.** The L1 data fee is not included.

## Roadmap

| Next                                       | Why                                                                                            |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------- |
| External audit                             | Before any real funds, and before choosing a licence                                           |
| Real post-quantum verifier                 | ZKNox ETHDILITHIUM in Solidity, or a Stylus ML-DSA verifier if Robinhood Chain enables Stylus |
| ERC-7579 module                            | The same guard for modular smart accounts (out of scope for v0.1)                              |
| Full ERC-7710 integration test             | Redeem through `DelegationManager` with a real DeleGator account                               |
| Delayed lowering in `LockdownRegistry`     | Match the module                                                                               |
| Dollar-denominated limits                  | Needs a price feed; per-token limits stay as the hard floor                                     |
| First module on mainnet                    | A test Safe creates a module and pays through it; nothing has used the deployed factory yet    |
| Testnet deployment                         | Mainnet went first; a testnet copy lets integrations test without real gas                    |

## Repository layout

```text
src/
  AccuardModule.sol           the Safe module
  AccuardModuleFactory.sol    one clone per Safe
  AccuardAgentRegistry.sol    agents listed by wallets that hold ACRD
  interfaces/                 ISafe, ISignatureVerifier, ILockdownRegistry
  verifiers/ECDSAVerifier.sol scheme 1
  enforcers/                  ERC-7710 caveat enforcers and LockdownRegistry (solc 0.8.23)
test/                         Foundry tests; utils/Base.t.sol deploys real Safe and Permit2
script/DeployTestnet.s.sol    testnet only (chain ID 46630)
script/DeployMainnet.s.sol    mainnet only (chain ID 4663)
script/DeployAgentRegistry.s.sol  the agent registry, mainnet only
snapshots/GasTest.json        gas per execute path
docs/                         internal review of the code deployed to mainnet
install-libs.sh               pinned libraries
```

## Security

Found a vulnerability? Do not open an issue. Follow the
[security policy](https://github.com/accuard-team/.github/blob/main/SECURITY.md).

## Licence

Private and unlicensed: all rights reserved, at least until audit. See [`NOTICE`](NOTICE).
Third-party libraries in `lib/` keep their own licences, including LGPL-3.0 for the Safe contracts.

# Internal security review, 2026-12-18

This is an internal review of the code deployed to Robinhood Chain mainnet on 2026-12-18
(sources at commit `aa3e067`; the deploy script was added in `1fba911`). It is **not an
independent audit**: it was done in one sitting, by reading all 1,478 lines of `src/`, running
the existing test suite, and writing confirmation tests. No static analyser (Slither, Aderyn)
and no formal verification were run. The contracts should still be described as not audited.

## Result

No way was found for the agent to move more than the configured caps, to change the policy, to
reach the Safe or the module as a call target, to replay a co-signature, or to take over a
module meant for another Safe. No critical or high-severity issue was found.

Six weaknesses are listed below. Three of them are already in the README's "Known limits".
Confirmation tests are in `test/ReviewPoC.t.sol`; each passes while the weakness is present.

## Checks run

| Check | Result |
| --- | --- |
| Existing test suite, pinned libraries | 182 passed, 0 failed, 1 skipped |
| Mainnet bytecode against local build | Same size for all six; three identical, three differ only in the trailing metadata hash |
| `TSTORE`/`TLOAD`/`MCOPY`/`PUSH0` on mainnet (`eth_call` probe) | Supported |
| Permit2 at `0x000000000022D473030F116dDEE9F6B43aC78BA3` on mainnet | Present |
| Safe 1.4.1 (`Safe`, `SafeL2`, proxy factory) and Safe 1.3.0 L2 at canonical addresses | Present |
| Safe 1.5.0 on mainnet | Not checked (addresses not known to the reviewer) |
| A module created and used on mainnet | Not done |

## Findings

### M-1. Frozen and Restricted do not stop allowances that were granted earlier

An ERC-20 or Permit2 allowance the agent granted while the level was Normal stays usable by
the spender after the level is raised, after the spender is taken off the allowlist, and after
the token's policy is removed. The module only gates new calls by the agent.
Test: `test_poc_frozenDoesNotStopExistingAllowance`. Not in the README.

Suggested: document it now. In a later version, track granted allowances per (token, spender)
so the Safe or guardian can revoke them in one call, or have incident runbooks revoke them.

### M-2. Unused allowances to several spenders add up above the daily cap

Approvals count against the cap on the day they are granted. Allowances left unused with
several allowlisted spenders can all be pulled on one day: the test moves 5,000 USDC on a day
with a 3,000 cap. Needs more than `dailyCap / maxPerTx` allowlisted spenders.
Test: `test_poc_allowancesAccumulateAcrossDays`. The "Known limits" section says this, but the
rules table says "Unused allowances cannot pile up over several days", which is true only for
one spender. The table should be corrected.

### M-3. With unlisted recipients on, the queue and co-signature are per call

Thirty payments of exactly `queueAbove` reach a new address in one block with no queue and no
co-signature (`test_poc_splitUnderQueueThreshold`). One queued payment just above the threshold
makes the address known for good (`test_poc_knownAfterOneSmallQueuedPayment`). The daily cap
is the only hard bound. Already in "Known limits". `MIN_QUEUE_DELAY` is 10 minutes, which is a
short window for a human to cancel.

Suggested for a later version: a per-recipient daily amount for unknown recipients.

### L-1. One allowlist is used for recipients and for spenders

An address allowlisted to be paid can also be given an approval, and an allowlisted router can
be paid directly. Combined with M-1 this lets a compromised agent turn a recipient into a
standing spender. Shown in `test_poc_frozenDoesNotStopExistingAllowance`. Suggested: two lists.

### L-2. No check that the agent, the firewall and the co-signer are different

`agent == firewall` is accepted (`test_poc_agentCanBeFirewall`); the agent can then send the
heartbeat itself and the dead-man switch never trips. Nothing ties the classical co-sign key to
the `firewall` address either. Suggested: refuse `agent == firewall` and `agent == guardian` in
the setters.

### L-3. Revoking needs the token to be configured

`approve(spender, 0)` is refused with `TokenNotConfigured` once the token's policy has been
removed, so the README's "always allowed (except in Frozen)" is not exact. The owners must
revoke such allowances themselves.

### Notes

- `AccuardCosignEnforcer`: the co-sign digest does not include the DelegationManager, and the
  used-flag is kept per manager. The same co-signature could be redeemed once per manager if
  the delegator signed the same delegation for more than one manager.
- The EIP-712 domain version is `"1"` while `VERSION` is `"0.1.0"`.
- A decoded token call to an address with no code succeeds and uses up cap; nothing moves.
- `LockdownRegistry.lower` is instant, unlike the module's delayed lowering (already listed
  under "Next").
- The deployer address has no role in any contract. The deployed contracts cannot be upgraded,
  so any fix means a new factory and new modules.
- Source code is not verified on the explorer yet.

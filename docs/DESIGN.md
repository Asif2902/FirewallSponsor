# FirewallSponsor Architecture & Design Specification

This document describes the internal architecture, storage layout, parallel-execution guarantees, evaluation pipeline, vault lifecycle, and EVM compatibility invariants of **FirewallSponsor** on **Pharos Atlantic Testnet (`v0.19.0`, Chain ID `688689`)**.

---

## 1. Protocol Integration (`ISponsor` & ERC-165)

Pharos Atlantic native gas sponsorship uses transaction type `0x53`. When executing a `0x53` transaction, the Pharos node:

1. Verifies the sponsor contract via **ERC-165** (`supportsInterface(0x01ffc9a7) == true` and `supportsInterface(0x1e0cf379) == true`) and checks that the sponsor has sufficient locked balance in `SponsorRegistry` (`0x6971878d08a820dcd2ac83a879752788ade4f6c5`) with no pending withdrawal exit.
2. Constructs the 8-field `ISponsor.PaymentContext` struct from the signed `0x53` transaction envelope:
   ```solidity
   struct PaymentContext {
       uint256 chainId;
       address sender;
       uint64 nonce;
       uint64 gasLimit;
       uint256 maxFeePerGas;
       uint256 effectivePriorityFeePerGas;
       Call[] calls;
       bytes payerData;
   }
   ```
3. Invokes `willPay(PaymentContext calldata ctx)` (`0x1e0cf379`) **before** executing `ctx.calls`, with `msg.sender` set to the transaction sender (`ctx.sender`).
4. Commits `willPay`'s state mutations and event logs (`Sponsored`) **if and only if** `willPay` returns canonical `true`:
   - **Approved (`true`)**: `willPay` writes and `Sponsored` log persist permanently, even if the subsequent target call reverts. The sponsor's `SponsorRegistry` vault pays the transaction gas fee (`gasUsed * effectiveGasPrice`).
   - **Declined (`false`, revert, or out-of-gas)**: The entire `willPay` execution frame rolls back (no state writes, no `Sponsored` log). On Pharos Atlantic `v0.19.0`, the transaction is included with `status = 0x0`, the target call is skipped, and `ctx.sender` pays the gas fee.

### Constructor & Safe-By-Default Deployment

```solidity
constructor(
    address registry_,
    address operator_,
    address initialIssuer_,
    uint128 globalMaxFeePerGas_
)
```

- **Deploys paused (`paused = true`)**: The contract refuses all sponsorship immediately after deployment until rules, budgets/issuers, and `SponsorRegistry` vault locks are verified and the owner explicitly calls `setPaused(false)`.
- **Non-zero configuration invariants**: `registry_ != address(0)`, `operator_ != address(0)`, and `globalMaxFeePerGas_ > 0` are enforced at construction.
- **Optional bootstrap issuer**: If `initialIssuer_ != address(0)`, `issuers[initialIssuer_] = true` is set and `IssuerSet(initialIssuer_, true)` is emitted.

---

## 2. Storage Layout & Parallel Write-Set Analysis

Pharos executes non-conflicting transactions in parallel. If a sponsor contract increments a global counter (such as `totalGasSponsored`, `globalTxCount`, or a shared pool balance) inside `willPay`, every sponsored transaction in a block collides on that single storage slot and is forced to serialize.

**FirewallSponsor writes ZERO shared global slots inside `willPay`.**

### Storage Classification

| Storage Variable | Keying | Accessed in `willPay` | Mutation Frequency |
|---|---|---|---|
| `paused`, `globalMaxFeePerGas` | packed singleton (1 slot) | Read (`SLOAD`, single cold slot) | Rare (owner/operator admin) |
| `rules[ruleKey]` (`_rules`) | `keccak256(target, selector)` | Read (`SLOAD`) | Rare (owner admin) |
| `argChecks[ruleKey]` (`_argChecks`) | `keccak256(target, selector)` | Read (`SLOAD` per check; lazy-loads `a`/`b`) | Rare (owner admin) |
| `issuers[signer]` | `address` | Read (`SLOAD`, voucher modes only) | Rare (owner admin) |
| `senderEpoch[sender]` | `address` | Read (`SLOAD`, voucher modes only) | Rare (per-sender revocation) |
| `budgetWei[sender]` | `address` (`ctx.sender`) | Read + **Write** (`BUDGET_ONLY`, `BUDGET_AND_VOUCHER`) | Per-tx, **sender-local** |
| `voucherSpent[sender][voucherId]` | `(address, bytes32)` | Read + **Write** (`VOUCHER_ONLY`, `BUDGET_AND_VOUCHER`) | Per-tx, **sender-local** |
| `granted[account]` | `address` | Never touched in `willPay` | Admin (`grantBudget` idempotency) |
| `topUpApplied[batchId]` | `bytes32` | Never touched in `willPay` | Admin (`topUpBudget` idempotency) |
| `owner`, `operator`, `registry` | singletons / `immutable` | Never written in `willPay` | Rare / immutable |

### Exact `willPay` Write-Set Cardinality

For any approved `0x53` transaction from sender $S$:

| `Rule.authMode` | Slots Written in `willPay` | Exact Written Slot(s) | Cross-Sender Conflict? |
|---|---|---|---|
| `BUDGET_ONLY` (`0`) | **1** | `budgetWei[S]` | **None** ($S_1 \neq S_2 \implies$ disjoint slots) |
| `VOUCHER_ONLY` (`1`) | **1** | `voucherSpent[S][voucherId]` | **None** ($S_1 \neq S_2 \implies$ disjoint slots) |
| `BUDGET_AND_VOUCHER` (`2`) | **2** | `budgetWei[S]`, `voucherSpent[S][voucherId]` | **None** ($S_1 \neq S_2 \implies$ disjoint slots) |

Because `budgetWei` is keyed by `msg.sender` and `voucherSpent` is keyed by `(msg.sender, voucherId)`, any two concurrent transactions from distinct senders $S_1 \neq S_2$ have strictly disjoint write sets—even when both target the exact same contract, selector, and rule—preserving full horizontal parallelism across users.

> [!NOTE]
> Even within a single sender $S$, Ethereum/Pharos account nonces serialize transactions from $S$ sequentially, guaranteeing that consecutive transactions sharing a budget or session voucher always observe each other's updated `budgetWei[S]` and `voucherSpent[S][voucherId]`.

---

## 3. Determinism Invariant

To behave predictably under parallel scheduling, mempool simulation, and off-chain `checkPayment` quoting, `willPay` enforces strict execution determinism:

- **Forbidden environment opcodes**: `willPay` and `_evaluate` NEVER read `block.timestamp`, `block.number`, `blockhash`, `prevrandao`, or `block.coinbase`.
- **Zero external contract calls**: `willPay` makes NO `CALL`, `STATICCALL`, or `DELEGATECALL` to any external contract (not to `Target`, not to `SponsorRegistry`, not to any oracle or token).
- **Sole precompile**: The only precompile invoked is `ecrecover` (`0x01`), which is pure, stateless, deterministic, and fixed-cost (3,000 gas).
- **Fork-safe domain separator**: `DOMAIN_SEPARATOR()` caches the EIP-712 domain hash computed at deployment (`name = "FirewallSponsor"`, `version = "1"`, `chainId`, `address(this)`) and recomputes dynamically if `block.chainid` ever differs from the deployment chain ID. `block.chainid` is itself deterministic for a given chain and is already validated against `ctx.chainId`.

Because time-based expiry cannot exist without `block.timestamp` or `block.number`, session lifetimes are expressed deterministically via **sender nonce windows** (`nonceFrom <= ctx.nonce <= nonceUntil`) combined with instant per-sender epoch revocation (`senderEpoch[ctx.sender]`). See [docs/VOUCHERS.md](VOUCHERS.md).

---

## 4. Evaluation Order & Fail-Fast Rationale (`_evaluate`)

`willPay(ctx)` performs a single entry guard—`if (ctx.sender != msg.sender) return false;`—before invoking the shared internal view function `_evaluate(ctx)`. Every check inside `_evaluate` is ordered from **cheapest / broadest rejection** to **most expensive / cryptographic verification**:

```text
Entry (willPay only): ctx.sender == msg.sender                [guard against direct caller spoofing]
  1. !paused                                                  -> Reason.Paused (1)
  2. ctx.chainId == block.chainid                             -> Reason.WrongChain (2)
  3. ctx.calls.length == 1                                    -> Reason.NotSingleCall (3)
  4. c.value == 0                                             -> Reason.NonZeroValue (4)
  5. c.data.length >= 4                                       -> Reason.ShortCalldata (5)
  6. rules[ruleKey].enabled                                   -> Reason.NoRule (6)
  7. ctx.gasLimit > 0 && ctx.gasLimit <= rule.maxGas          -> Reason.GasCapExceeded (7)
  8. ctx.maxFeePerGas <= effectiveMaxFeePerGas (uint128)      -> Reason.FeeCapExceeded (8)
  9. minDataLen <= c.data.length <= maxDataLen (if != 0)      -> Reason.CalldataLength (9)
 10. ArgRules.evaluateStorage(argChecks[ruleKey], c.data)     -> Reason.ArgRuleFailed (10, idx)
 11. reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas    [guaranteed < 2^192, zero overflow]
 12. [If authMode != VOUCHER_ONLY]
       budgetWei[ctx.sender] >= reserveWei (and != 0)         -> Reason.NoBudget (11)
 13. [If authMode != BUDGET_ONLY]
       a. ctx.payerData.length != 0                           -> Reason.VoucherMissing (12)
       b. length == 158 && version == 0x01                    -> Reason.VoucherMalformed (13)
       c. v.epoch == senderEpoch[ctx.sender]                  -> Reason.VoucherEpochRevoked (14)
       d. v.nonceFrom <= v.nonceUntil
          && v.nonceFrom <= ctx.nonce <= v.nonceUntil         -> Reason.NonceOutsideWindow (15)
       e. v.maxGasLimit > 0 && v.budgetWei > 0
          && ctx.gasLimit <= v.maxGasLimit
          && ctx.maxFeePerGas <= v.maxFeePerGas               -> Reason.VoucherLimits (16)
       f. v.dataHash == 0 || v.dataHash == keccak256(c.data)  -> Reason.DataHashMismatch (17)
       g. canonical (r,s,v) + ecrecover -> issuers[signer]    -> Reason.BadSignature (18)
       h. reserveWei <= v.budgetWei &&
          voucherSpent <= v.budgetWei - reserveWei            -> Reason.VoucherBudgetExhausted (19)
 14. Return (Reason.Approved (0), 0, reserveWei, ruleKey, voucherId)
```

### Why This Ordering Matters

1. **Zero wasted cryptography on invalid calls**: Malformed transactions, unconfigured targets, gas/fee ceiling violations, wrong calldata lengths, and revert-firewall failures (`ArgRuleFailed`) all reject *before* hashing EIP-712 data or calling `ecrecover` (3,000 gas).
2. **Overflow-proof `reserveWei` by construction**: Step 7 bounds `ctx.gasLimit <= rule.maxGas` (`uint64`, $< 2^{64}$) and Step 8 bounds `ctx.maxFeePerGas <= effectiveMaxFeePerGas` (`uint128`, $< 2^{128}$). Therefore, in Step 11:
   $$\text{reserveWei} = \text{uint256}(\text{ctx.gasLimit}) \times \text{ctx.maxFeePerGas} < 2^{64} \times 2^{128} = 2^{192} \ll 2^{256}$$
   An adversarial `ctx.maxFeePerGas = type(uint256).max` is rejected cleanly at Step 8 (`FeeCapExceeded`) before multiplication can ever overflow.
3. **Budget-before-voucher short-circuit in `BUDGET_AND_VOUCHER`**: A single `SLOAD` on `budgetWei[ctx.sender]` (Step 12) rejects broke senders immediately without parsing `payerData` or running `ecrecover`.
4. **Overflow-safe voucher budget math**: Step 13h uses subtraction (`reserveWei > v.budgetWei || voucherSpent[sender][digest] > uint256(v.budgetWei) - reserveWei`) instead of addition (`voucherSpent + reserveWei > v.budgetWei`), preventing wrap-around regardless of `reserveWei`.

---

## 5. `checkPayment` vs. `willPay` Parity

`FirewallSponsor` exposes two entry points backed by the **exact same `_evaluate(ctx)` logic**:

| Property | `willPay(PaymentContext calldata ctx)` | `checkPayment(PaymentContext calldata ctx)` |
|---|---|---|
| Mutability | `external` (state-changing) | `external view` |
| `ctx.sender == msg.sender` check | **Enforced first** (returns `false` if mismatched) | **Not enforced** (allows any RPC caller to simulate, matching `ChallengeSponsor.checkPayment`) |
| Policy evaluation | Calls `_evaluate(ctx)` | Calls `_evaluate(ctx)` |
| Return type | `bool` (`true` iff `Reason.Approved`) | `(Reason reason, uint8 failedArgIndex, uint256 reserveWei, bytes32 ruleKey, bytes32 voucherId)` |
| State updates on approval | Decrements `budgetWei` and/or increments `voucherSpent` | None |
| Event emitted on approval | `Sponsored(ctx.sender, ctx.nonce, ruleKey, reserveWei, voucherId)` | None |

Because both functions share `_evaluate(ctx)`, calling `checkPayment(ctx)` at a pre-send block via `eth_call` gives wallets, relayers, and verification scripts an exact, deterministic forecast of whether `willPay` will approve or decline—and the exact `Reason` code (and `failedArgIndex`) for any decline.

> [!IMPORTANT]
> **Worst-case reservation accounting**: Because `willPay` executes *before* the target call, `gasUsed` is not yet known when `willPay` updates accounting. `FirewallSponsor` conservatively reserves `reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas` against `budgetWei[sender]` and `voucherSpent[sender][voucherId]`. The `SponsorRegistry` protocol layer only debits actual `gasUsed * effectiveGasPrice` from the vault, so sponsor-side accounting is strictly conservative (never under-accounts gas).

---

## 6. `SponsorRegistry` Vault Lifecycle & Water-Level Math

`FirewallSponsor` manages its own native PROS collateral inside Pharos Atlantic's `SponsorRegistry` (`0x6971878d08a820dcd2ac83a879752788ade4f6c5`) through `onlyOwner` administrative functions:

- `setVaultMaxGasPrice(uint256 priceWei)` -> calls `registry.setMaxGasPrice(priceWei)`
- `fundAndLock() external payable` -> locks `msg.value` if non-zero, or `address(this).balance` if `msg.value == 0`, via `registry.lock{value: amount}()`
- `requestVaultExit()` -> calls `registry.withdraw(lockedBalance)` (full locked balance; sponsorship stops immediately while exit is pending)
- `claimVaultExit()` -> calls `registry.claim()`, measures the claimed native PROS delta, and forwards it directly to `owner` (emitting `VaultExitClaimed(owner, claimed)`)
- `sweep(address payable to)` -> transfers any residual native PROS held on `FirewallSponsor` to `to`
- Views: `lockedBalance()` and `vaultStatus()` returning `(lockedWei, maxGasPriceWei, pendingExitWei, exitReadyBlock)`.

### Water-Level Math on Pharos Atlantic

`SponsorRegistry` enforces a minimum locked balance ("water level") proportional to the sponsor's configured `maxGasPrice`:

$$\text{Water Level (PROS)} \approx 20\text{B gas} \times \text{maxGasPrice}$$

| Configured `maxGasPrice` | Approximate Water Level | Typical Track 1 Setting |
|---|---|---|
| `10 gwei` (`10_000_000_000 wei`) | `~200 PROS` | Low-fee ceiling profile |
| `20 gwei` (`20_000_000_000 wei`) | `~400 PROS` | Default Atlantic Track 1 profile (`config.atlantic.json`) |

If `lockedBalanceOf(FirewallSponsor)` falls below the water level required by `maxGasPriceOf(FirewallSponsor)`, or if a withdrawal exit is pending (`pendingExitWei > 0`), the Pharos node rejects new `0x53` transactions naming `FirewallSponsor` before inclusion (`REJECTED_BEFORE_INCLUSION`). Operators should always lock a buffer above the water level and monitor `vaultStatus()` via `npm run preflight`.

### Operational Lifecycle

1. **Deploy & Bootstrap**:
   - Deploy `FirewallSponsor` (starts `paused = true`).
   - Configure rules (`setRule`), issuers (`setIssuer`), and budgets (`grantBudget`).
   - Call `setVaultMaxGasPrice(20 gwei)` (or `10 gwei`) and `fundAndLock{value: ...}()` above the water level.
   - Verify `vaultStatus()` and `supportsInterface(0x1e0cf379)`.
   - Call `setPaused(false)`.
2. **Safe Wind-Down / Exit**:
   - Call `setPaused(true)` to stop approving new transactions cleanly.
   - Call `requestVaultExit()` (locks out sponsorship at the registry layer and starts the delay timer of `getWithdrawDelayBlocks()` blocks).
   - Once `block.number >= exitReadyBlock`, call `claimVaultExit()` (automatically forwards the claimed balance to `owner`).
   - Optionally call `sweep(treasuryAddress)` to recover any residual native PROS sent directly to the contract.

---

## 7. Compiler & EVM Target Compatibility (`evm_version = "paris"`)

`contracts/foundry.toml` pins:

```toml
solc_version = "0.8.24"
evm_version = "paris"
optimizer = true
optimizer_runs = 200
```

Targeting `paris` deliberately avoids post-Merge opcodes (`PUSH0` from Shanghai, `TLOAD`/`TSTORE` and `MCOPY` from Cancun). This guarantees bytecode compatibility with Pharos Atlantic `v0.19.0`, Foundry fork simulations (`forge test --fork-url`), and block-explorer source verification without invalid-opcode faults.

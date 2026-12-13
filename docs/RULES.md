# Calldata Revert Firewall & Rule Engine Reference

This document is the complete operator and developer reference for configuring `FirewallSponsor`'s deterministic calldata revert firewall: `Rule`, `AuthMode`, `ArgCheck`, the 8 `Op` operators, calldata word offset math, ABI encoding caveats, worked `ReferenceApp` examples, and the complete `Reason` code table (`0..20`).

---

## 1. Rule Keys & `Rule` Struct

Every policy rule is uniquely addressed by `(target, selector)`:

```solidity
bytes32 ruleKey = computeRuleKey(address target, bytes4 selector);
// = keccak256(abi.encodePacked(target, selector))
```

### `Rule` Struct (`IFirewallSponsor.sol`)

```solidity
struct Rule {
    bool enabled;         // must be true for setRule; false disables / removed via removeRule
    AuthMode authMode;    // BUDGET_ONLY (0), VOUCHER_ONLY (1), or BUDGET_AND_VOUCHER (2)
    uint64 maxGas;        // per-tx gasLimit ceiling (must be > 0 when enabled)
    uint128 maxFeePerGas; // per-tx maxFeePerGas ceiling (0 = inherit globalMaxFeePerGas)
    uint32 minDataLen;    // minimum calldata length in bytes, including 4-byte selector (>= 4 when enabled)
    uint32 maxDataLen;    // maximum calldata length in bytes, including selector (0 = unbounded)
}
```

### Validation Invariants in `setRule`

When the owner calls `setRule(target, selector, rule, checks)`:

- `target != address(0)` (reverts `ZeroAddress()` otherwise).
- `selector != bytes4(0)` (reverts `InvalidRule()` otherwise).
- `checks.length <= MAX_ARG_CHECKS` (`MAX_ARG_CHECKS = 8`; exceeding reverts `TooManyArgChecks()`).
- If `rule.enabled`:
  - `rule.maxGas > 0`
  - `rule.minDataLen >= 4`
  - `rule.maxDataLen == 0 || rule.maxDataLen >= rule.minDataLen`
- Every `ArgCheck` in `checks` must pass `ArgRules.validateCheck`: `op != Op.NONE` and (for `Op.RANGE`) `a <= b` (reverts `InvalidRule()` otherwise).
- Calling `removeRule(target, selector)` deletes both `_rules[ruleKey]` and `_argChecks[ruleKey]` and emits `RuleRemoved`.

---

## 2. Authorization Modes (`AuthMode`)

| Enum Value | Name | On-Chain `budgetWei[sender]` Required? | 158-Byte Voucher Required? | `willPay` Slots Written | Typical Use Case |
|---|---|---|---|---|---|
| `0` | `BUDGET_ONLY` | Yes (`>= reserveWei`) | No (`payerData` ignored) | 1 (`budgetWei`) | Static allowlisted users with pre-funded per-account allowances (e.g., challenge / internal accounts). |
| `1` | `VOUCHER_ONLY` | No | Yes (capped by `v.budgetWei`) | 1 (`voucherSpent`) | Self-serve dApp onboarding: off-chain backend mints session vouchers for new users without on-chain allowlist txs. |
| `2` | `BUDGET_AND_VOUCHER` | Yes (`>= reserveWei`) | Yes (capped by `v.budgetWei`) | 2 (`budgetWei`, `voucherSpent`) | Defense-in-depth: combines an on-chain lifetime user ceiling with short-lived per-session vouchers. |

---

## 3. `ArgCheck` & Calldata Word Offset Math

Each `ArgCheck` inspects a single 32-byte ABI head word inside `ctx.calls[0].data`:

```solidity
struct ArgCheck {
    uint16 word; // 0-indexed 32-byte argument word after the 4-byte function selector
    Op op;       // deterministic comparison operator (1..8)
    uint256 a;   // primary operand (or lower bound for RANGE / mask for BITMASK_*)
    uint256 b;   // secondary operand (upper bound for RANGE; ignored by other ops)
}
```

### Byte Offset Formula

In Solidity ABI encoding, bytes `0..3` hold the 4-byte function selector and each subsequent static argument occupies a 32-byte big-endian word:

$$\text{startByte} = 4 + 32 \times \text{word}, \qquad \text{endByte (exclusive)} = 4 + 32 \times (\text{word} + 1)$$

| `word` Index | Calldata Byte Slice `[start, end)` | Minimum `c.data.length` Required | ABI Position |
|---|---|---|---|
| *(selector)* | `[0, 4)` | `4` | 4-byte function selector |
| `0` | `[4, 36)` | `36` | 1st 32-byte static word (`arg0`) |
| `1` | `[36, 68)` | `68` | 2nd 32-byte static word (`arg1`) |
| `2` | `[68, 100)` | `100` | 3rd 32-byte static word (`arg2`) |
| `k` | `[4 + 32k, 36 + 32k)` | `36 + 32k` | $(k+1)$-th 32-byte static word |

### Out-of-Bounds Behavior & Storage Gas Optimization

If `c.data.length < 4 + 32 * (word + 1)`, `ArgRules.evaluateStorage` fails safely without reverting and returns `(false, failedArgIndex)` -> `(Reason.ArgRuleFailed (10), failedArgIndex)`. As a best practice, always set `rule.minDataLen >= 4 + 32 * (maxWord + 1)` so truncated calldata fails fast at Step 9 (`Reason.CalldataLength (9)`).

To minimize SLOAD gas inside `willPay`, `ArgRules.evaluateStorage` reads the packed `(word, op)` slot first, skips loading `a` for `Op.NONZERO_ADDR`, and only loads `b` for `Op.RANGE`.

---

## 4. Operators (`Op`)

`ArgRules` evaluates every check sequentially (`i = 0 .. checks.length - 1`) and returns on the first failing index `i`:

| Code | Operator | Predicate (over 256-bit unsigned `word`) | Uses `a`? | Uses `b`? | Notes |
|---|---|---|---|---|---|
| `0` | `NONE` | *(invalid)* | — | — | Rejected in `setRule` (`InvalidRule`). |
| `1` | `EQ` | `word == a` | Yes | No | Exact match (enums, constants, bool `0`/`1`, fixed token/pool address). |
| `2` | `NEQ` | `word != a` | Yes | No | Non-zero check (`a = 0`) or blocklisting a forbidden sentinel value. |
| `3` | `LTE` | `word <= a` | Yes | No | Upper bound (e.g., `bool` check `LTE 1`, `uint8` check `LTE 255`, max amount). |
| `4` | `GTE` | `word >= a` | Yes | No | Lower bound (e.g., `ReferenceApp.run(n)` with `GTE 1`). |
| `5` | `RANGE` | `a <= word && word <= b` | Yes | Yes | Inclusive interval; `setRule` requires `a <= b`. |
| `6` | `NONZERO_ADDR` | `word != 0 && (word >> 160) == 0` | No | No | Enforces non-zero canonical ABI-encoded `address` with clean upper 96 bits. |
| `7` | `BITMASK_ALL` | `(word & a) == a` | Yes | No | Requires **all** bits set in mask `a` to be `1` in `word`. |
| `8` | `BITMASK_ANY` | `(word & a) != 0` | Yes | No | Requires **at least one** bit in mask `a` to be `1` in `word`. |

### Why `NONZERO_ADDR` Checks Dirty Upper 96 Bits

A naive non-zero address check (`address(uint160(word)) != address(0)`) is vulnerable to **ABI-decoding revert griefing**:

- An attacker encodes `word = (1 << 160) | uint256(uint160(validAddr))`.
- The lower 160 bits look like a valid non-zero address, so a naive sponsor approves `willPay`.
- When the target contract (compiled with Solidity `>=0.8.0`) ABI-decodes the `address` parameter, Solidity's strict ABI decoder checks that the upper 96 bits are zero and **reverts immediately**, burning the sponsor's gas.

`Op.NONZERO_ADDR` checks **both** `word != 0` AND `(word >> 160) == 0`, rejecting dirty-bit addresses in `willPay` before sponsorship.

---

## 5. Static vs. Dynamic ABI Type Guidance

| Solidity Parameter Type | How to Guard in `FirewallSponsor` | Caveats |
|---|---|---|
| `uint256` | `EQ`, `NEQ`, `LTE`, `GTE`, `RANGE`, `BITMASK_*` | Direct 32-byte word match. |
| Narrow unsigned (`uint8`..`uint248`) | `LTE type(uintN).max` (or `RANGE [min, max]`) | Blocks both business-logic violations and dirty upper-bit ABI reverts. |
| `bool` | `LTE 1` (any valid bool), `EQ 1` (`true`), `EQ 0` (`false`) | `LTE 1` rejects dirty-bit bools (`>= 2`) that cause Solidity ABI decoding reverts. |
| `address` | `NONZERO_ADDR` (any non-zero address) or `EQ uint256(uint160(addr))` (pinned address) | Both reject dirty upper 96 bits (`EQ` implicitly enforces `(word >> 160) == 0`). |
| `bytes1`..`bytes32` | `EQ`, `NEQ`, `BITMASK_*` (right-padded for `bytes1..bytes31`) | Remember fixed `bytesN` are left-aligned (high-order bytes) in ABI words. |
| Signed `intN` | `EQ` / `NEQ` safely; avoid naive `LTE`/`GTE`/`RANGE` across `0` | `ArgRules` treats every 32-byte word as **unsigned `uint256`**. Negative two's-complement values have the high bit set (`>= 2^255`). |
| Static tuples / fixed arrays (`uint256[3]`) | Flattened inline into consecutive 32-byte words (`word = 0, 1, 2, ...`) | Works directly as long as every element is static. |
| Dynamic types (`bytes`, `string`, `T[]`, dynamic structs) | Set `minDataLen`/`maxDataLen` + validate static prefix words; for exact payload guarantees, use a **voucher with `dataHash = keccak256(calldata)`** | In standard ABI encoding, the head word of a dynamic parameter is a byte offset pointer, not the element value itself. `ArgCheck` does not dereference dynamic pointers. |

---

## 6. Worked Examples: `ReferenceApp` (`0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983`)

### Example A: `ReferenceApp.run(uint256 n)` (`n >= 1`)

`ReferenceApp.run(uint256 n)` (selector `0xa444f5e9`) reverts on-chain whenever `n == 0`. To stop revert-draining before sponsorship:

```solidity
Rule memory rule = Rule({
    enabled: true,
    authMode: AuthMode.BUDGET_ONLY, // or VOUCHER_ONLY / BUDGET_AND_VOUCHER
    maxGas: 280_000,                // config.atlantic.json referenceAppMaxGas
    maxFeePerGas: 0,                // 0 => inherits globalMaxFeePerGas (20 gwei)
    minDataLen: 36,                 // 4-byte selector + 32-byte uint256
    maxDataLen: 36                  // exact length: rejects trailing junk bytes
});

ArgCheck[] memory checks = new ArgCheck[](1);
checks[0] = ArgCheck({
    word: 0,                        // bytes [4, 36)
    op: Op.GTE,                     // require n >= 1
    a: 1,
    b: 0
});

sponsor.setRule(0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983, bytes4(0xa444f5e9), rule, checks);
```

#### Step-by-Step Evaluation Trace

- **Call 1 — `run(0)`** (`0xa444f5e9` + 32 zero bytes, 36 bytes total):
  - Passes Steps 1–8 (unpaused, chain `688689`, single call, `value == 0`, length `>= 4`, rule enabled, gas/fee caps OK).
  - Passes Step 9 (`36 <= 36 <= 36`).
  - **Fails Step 10**: `word 0` = `0`; `Op.GTE(0, 1)` is `false` -> returns `(Reason.ArgRuleFailed (10), failedArgIndex = 0)`.
  - `willPay` returns `false`, rolls back, emits NO `Sponsored` log. Sponsor pays **0**; sender pays declined-tx gas.
- **Call 2 — `run(1)`** (`0xa444f5e9` + `...0001`, 36 bytes total):
  - Passes Step 10 (`Op.GTE(1, 1)` is `true`).
  - Proceeds to Step 11 (`reserveWei`) and Step 12/13 (budget/voucher check).
  - On approval, emits `Sponsored` and deducts `reserveWei`.

### Example B: `ReferenceApp.ping()` (0-arg function)

`ReferenceApp.ping()` (selector `0x5c36b186`) takes no arguments:

```solidity
Rule memory pingRule = Rule({
    enabled: true,
    authMode: AuthMode.VOUCHER_ONLY, // or BUDGET_ONLY
    maxGas: 280_000,
    maxFeePerGas: 0,
    minDataLen: 4,                   // exact 4-byte selector only
    maxDataLen: 4
});
ArgCheck[] memory noChecks = new ArgCheck[](0);
sponsor.setRule(0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983, bytes4(0x5c36b186), pingRule, noChecks);
```

---

## 7. Complete `Reason` Enum Lookup Table (`0..20`)

| Code | Name | Evaluation Step | Trigger Condition | Operator / Caller Action |
|---|---|---|---|---|
| `0` | `Approved` | Step 14 | All policy, calldata, budget, and voucher checks passed. | Transaction approved for sponsorship. |
| `1` | `Paused` | Step 1 | `paused == true`. | Unpause via `setPaused(false)` (owner) once configured and funded. |
| `2` | `WrongChain` | Step 2 | `ctx.chainId != block.chainid`. | Sign `0x53` tx with Chain ID `688689`. |
| `3` | `NotSingleCall` | Step 3 | `ctx.calls.length != 1`. | Submit a single-call `0x53` transaction. |
| `4` | `NonZeroValue` | Step 4 | `ctx.calls[0].value != 0`. | Send `value = 0` (native transfers are not sponsored). |
| `5` | `ShortCalldata` | Step 5 | `ctx.calls[0].data.length < 4`. | Provide valid ABI calldata including a 4-byte selector. |
| `6` | `NoRule` | Step 6 | `!rules[computeRuleKey(to, selector)].enabled`. | Configure an enabled rule for `(target, selector)` via `setRule`. |
| `7` | `GasCapExceeded` | Step 7 | `ctx.gasLimit == 0 \|\| ctx.gasLimit > rule.maxGas`. | Lower `gasLimit` within `rule.maxGas` (and > 0). |
| `8` | `FeeCapExceeded` | Step 8 | `ctx.maxFeePerGas > (rule.maxFeePerGas != 0 ? rule.maxFeePerGas : globalMaxFeePerGas)`. | Lower `maxFeePerGas` within the rule/global cap. |
| `9` | `CalldataLength` | Step 9 | `len < rule.minDataLen \|\| (rule.maxDataLen != 0 && len > rule.maxDataLen)`. | Fix truncated or padded calldata length. |
| `10` | `ArgRuleFailed` | Step 10 | `argChecks[ruleKey][failedArgIndex]` returned `false` (or word out of bounds). | Inspect `failedArgIndex` via `checkPayment` and fix the offending argument. |
| `11` | `NoBudget` | Step 12 | `authMode != VOUCHER_ONLY` and (`budgetWei[sender] == 0 \|\| budgetWei[sender] < reserveWei`). | Grant or top up the sender's budget (`grantBudget` / `topUpBudget`). |
| `12` | `VoucherMissing` | Step 13a | `authMode != BUDGET_ONLY` and `ctx.payerData.length == 0`. | Attach a 158-byte signed voucher in `payerData`. |
| `13` | `VoucherMalformed` | Step 13b | `ctx.payerData.length != 158 \|\| uint8(ctx.payerData[0]) != 0x01`. | Re-encode the voucher using the frozen 158-byte v1 layout. |
| `14` | `VoucherEpochRevoked` | Step 13c | `v.epoch != senderEpoch[ctx.sender]`. | Re-issue voucher using the sender's current `senderEpoch`. |
| `15` | `NonceOutsideWindow` | Step 13d | `v.nonceFrom > v.nonceUntil \|\| ctx.nonce < v.nonceFrom \|\| ctx.nonce > v.nonceUntil`. | Re-issue voucher covering the sender's current on-chain nonce. |
| `16` | `VoucherLimits` | Step 13e | `v.maxGasLimit == 0 \|\| v.budgetWei == 0 \|\| ctx.gasLimit > v.maxGasLimit \|\| ctx.maxFeePerGas > v.maxFeePerGas`. | Stay within the voucher's `maxGasLimit` and `maxFeePerGas`, or request a new voucher. |
| `17` | `DataHashMismatch` | Step 13f | `v.dataHash != bytes32(0) && v.dataHash != keccak256(c.data)`. | Submit the exact calldata committed to in `v.dataHash`. |
| `18` | `BadSignature` | Step 13g | Invalid `(r, s, v)` (zero `r`, high `s`, `v ∉ {27, 28}`), `ecrecover == address(0)`, or `!issuers[signer]`. | Sign with an allowlisted issuer key over the exact `(sender, target, selector, chainId, verifyingContract)`. |
| `19` | `VoucherBudgetExhausted` | Step 13h | `reserveWei > v.budgetWei \|\| voucherSpent[sender][digest] > uint256(v.budgetWei) - reserveWei`. | Request a fresh voucher (new window/parameters) or lower `gasLimit`/`maxFeePerGas`. |
| `20` | `SenderMismatch` | `willPay` entry | `ctx.sender != msg.sender` (direct spoofing call to `willPay`). | Only the Pharos `0x53` runtime (or `ctx.sender`) may invoke `willPay`; use `checkPayment` for off-chain simulation. |

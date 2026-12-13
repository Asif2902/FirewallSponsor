# SPEC_FREEZE.md — Shared Contract, Voucher, CLI & Evidence Specification

This document freezes all cross-component interfaces for **FirewallSponsor** (Pharos Atlantic Testnet, Chain ID `688689`, v0.19.0). Every contract, library, test, TypeScript CLI tool, and verification script must conform strictly to these definitions.

---

## 1. Fixed Pharos Protocol Constants

- **Chain ID**: `688689`
- **Native Token**: `PROS`
- **Transaction Type**: `0x53`
- **`ISponsor.willPay` Selector / ERC-165 ID**: `0x1e0cf379`
- **ERC-165 ID**: `0x01ffc9a7`
- **SponsorRegistry**: `0x6971878d08a820dcd2ac83a879752788ade4f6c5`
- **ChallengeSponsor**: `0xfa219F1493D5ee63cEbC266327E40F0A299D431B`
- **ReferenceApp**: `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983` (`run(uint256)` = `0xa444f5e9`, `ping()` = `0x5c36b186`)
- **Solidity Compiler**: `0.8.24`, `evm_version = "paris"`, `optimizer = true`, `optimizer_runs = 200`

---

## 2. FirewallSponsor Constructor & Storage Invariants

```solidity
constructor(
    address registry_,
    address operator_,
    address initialIssuer_,
    uint128 globalMaxFeePerGas_
)
```
- Deploys **paused** (`paused = true`).
- `registry_ != address(0)`, `operator_ != address(0)`, `globalMaxFeePerGas_ > 0`.
- If `initialIssuer_ != address(0)`, sets `issuers[initialIssuer_] = true` and emits `IssuerSet(initialIssuer_, true)`.
- **Parallel-execution invariant**: `willPay` ONLY writes per-sender slots:
  - `BUDGET_ONLY`: writes 1 slot (`budgetWei[msg.sender]`).
  - `VOUCHER_ONLY`: writes 1 slot (`voucherSpent[msg.sender][voucherId]`).
  - `BUDGET_AND_VOUCHER`: writes 2 slots (`budgetWei[msg.sender]` and `voucherSpent[msg.sender][voucherId]`).
  - **Zero** shared global slots written inside `willPay`.
- **Determinism invariant**: `willPay` MUST NOT read `block.timestamp`, `block.number`, `blockhash`, `prevrandao`, `coinbase`, or make any external contract calls (only the pure `ecrecover` precompile `0x01`).

---

## 3. Packed Voucher Binary Layout (`158` bytes, Big-Endian)

`sender`, `target`, and `selector` are omitted from `payerData` and sourced directly from `PaymentContext` (`ctx.sender`, `ctx.calls[0].to`, `bytes4(ctx.calls[0].data[:4])`) when computing the EIP-712 digest.

| Byte Offset | Size | Field | Solidity Type | Validation |
|---|---|---|---|---|
| `0` | `1` | `version` | `uint8` | Must equal `0x01` (`VoucherMalformed` otherwise) |
| `1..8` | `8` | `nonceFrom` | `uint64` | `nonceFrom <= nonceUntil` and `nonceFrom <= ctx.nonce <= nonceUntil` |
| `9..16` | `8` | `nonceUntil` | `uint64` | inclusive upper bound on `ctx.nonce` |
| `17..20` | `4` | `epoch` | `uint32` | Must equal `senderEpoch[ctx.sender]` |
| `21..28` | `8` | `maxGasLimit` | `uint64` | `> 0` and `ctx.gasLimit <= maxGasLimit` |
| `29..44` | `16` | `maxFeePerGas` | `uint128` | `ctx.maxFeePerGas <= maxFeePerGas` |
| `45..60` | `16` | `budgetWei` | `uint128` | `> 0` and `voucherSpent[sender][voucherId] + reserveWei <= budgetWei` |
| `61..92` | `32` | `dataHash` | `bytes32` | `0x00..00` = any calldata passing rule; else must equal `keccak256(calldata)` |
| `93..124` | `32` | `r` | `bytes32` | `r != 0` |
| `125..156` | `32` | `s` | `bytes32` | `0 < uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0` |
| `157` | `1` | `v` | `uint8` | Must be `27` or `28` |
| **Total** | **158** | | | |

---

## 4. EIP-712 Domain & TypeHash

- **Domain**:
  ```
  EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
  ```
  - `name = "FirewallSponsor"`
  - `version = "1"`
  - `chainId = block.chainid` (688689 on Atlantic)
  - `verifyingContract = address(FirewallSponsor)`
- **Voucher Type String**:
  ```
  Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)
  ```
- **Struct Hash**:
  ```solidity
  keccak256(
      abi.encode(
          VOUCHER_TYPEHASH,
          sender,
          target,
          selector,
          dataHash,
          nonceFrom,
          nonceUntil,
          epoch,
          maxGasLimit,
          maxFeePerGas,
          budgetWei
      )
  )
  ```
- **Digest & Voucher ID**:
  ```solidity
  digest = keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
  voucherId = digest;
  ```

---

## 5. Exact Evaluation Order (`_evaluate`)

`willPay(ctx)` first checks `if (ctx.sender != msg.sender) return false;`, then calls `_evaluate(ctx)`.
`checkPayment(ctx)` calls `_evaluate(ctx)` directly (no `msg.sender` restriction, matching `ChallengeSponsor.checkPayment`).

1. `paused` -> `Reason.Paused` (1)
2. `ctx.chainId != block.chainid` -> `Reason.WrongChain` (2)
3. `ctx.calls.length != 1` -> `Reason.NotSingleCall` (3)
4. `c.value != 0` -> `Reason.NonZeroValue` (4)
5. `c.data.length < 4` -> `Reason.ShortCalldata` (5)
6. `!rules[ruleKey].enabled` -> `Reason.NoRule` (6)
7. `ctx.gasLimit == 0 || ctx.gasLimit > rule.maxGas` -> `Reason.GasCapExceeded` (7)
8. `ctx.maxFeePerGas > (rule.maxFeePerGas != 0 ? rule.maxFeePerGas : globalMaxFeePerGas)` -> `Reason.FeeCapExceeded` (8)
9. `c.data.length < rule.minDataLen || (rule.maxDataLen != 0 && c.data.length > rule.maxDataLen)` -> `Reason.CalldataLength` (9)
10. `ArgRules.evaluateStorage(argChecks[ruleKey], c.data)` fails at index `i` -> `(Reason.ArgRuleFailed (10), i)`
11. `reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas`
12. If `rule.authMode != AuthMode.VOUCHER_ONLY`: `budgetWei[ctx.sender] == 0 || budgetWei[ctx.sender] < reserveWei` -> `Reason.NoBudget` (11)
13. If `rule.authMode != AuthMode.BUDGET_ONLY`:
    - `ctx.payerData.length == 0` -> `Reason.VoucherMissing` (12)
    - `ctx.payerData.length != 158 || uint8(ctx.payerData[0]) != 0x01` -> `Reason.VoucherMalformed` (13)
    - `v.epoch != senderEpoch[ctx.sender]` -> `Reason.VoucherEpochRevoked` (14)
    - `v.nonceFrom > v.nonceUntil || ctx.nonce < v.nonceFrom || ctx.nonce > v.nonceUntil` -> `Reason.NonceOutsideWindow` (15)
    - `v.maxGasLimit == 0 || v.budgetWei == 0 || ctx.gasLimit > v.maxGasLimit || ctx.maxFeePerGas > v.maxFeePerGas` -> `Reason.VoucherLimits` (16)
    - `v.dataHash != bytes32(0) && v.dataHash != keccak256(c.data)` -> `Reason.DataHashMismatch` (17)
    - `signer == address(0) || !issuers[signer]` -> `Reason.BadSignature` (18)
    - `reserveWei > v.budgetWei || voucherSpent[ctx.sender][digest] > uint256(v.budgetWei) - reserveWei` -> `Reason.VoucherBudgetExhausted` (19)
14. Return `(Reason.Approved (0), 0, reserveWei, ruleKey, voucherId)`.

---

## 6. Evidence JSON Schema (`evidence/*.json`)

Every boundary step emits a deterministic JSON record:
```json
{
  "case": "B1-firewall-run0",
  "family": "B",
  "sponsor": "0x...",
  "sender": "0x...",
  "txHash": "0x...",
  "blockNumber": 0,
  "type": "0x53",
  "status": "0x0",
  "gasLimit": "220000",
  "gasUsed": "50200",
  "effectiveGasPrice": "10000000000",
  "actualGasFeeWei": "502000000000000",
  "decision": {
    "reason": "ArgRuleFailed",
    "reasonCode": 10,
    "failedArgIndex": 0,
    "source": "checkPayment at pre-send block"
  },
  "senderBalance": {
    "before": "wei",
    "after": "wei",
    "delta": "wei",
    "blocks": [0, 0]
  },
  "sponsorBudget": {
    "account": "0x...",
    "before": "wei",
    "after": "wei",
    "blocks": [0, 0]
  },
  "sponsoredLog": null,
  "feeBearer": "sender | sponsor | unknown",
  "classification": "DECLINED | APPROVED_SUCCESS | APPROVED_REVERTED | REJECTED_BEFORE_INCLUSION | SELF_PAID_STANDARD_TX | DRY_RUN_PREVIEW | INCONCLUSIVE_TIMEOUT",
  "explorer": "https://atlantic.pharosscan.xyz/tx/0x..."
}
```

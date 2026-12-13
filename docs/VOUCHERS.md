# Deterministic Nonce-Window EIP-712 Session Vouchers

This document specifies the binary wire format, EIP-712 domain and struct hashing, implicit context binding, operational lifecycle, edge cases, and CLI minting workflow for **FirewallSponsor** session vouchers.

---

## 1. Why Nonce Windows Instead of Timestamps?

Conventional ERC-4337 paymasters expire off-chain approvals using `validUntil` / `validAfter` against `block.timestamp` or `block.number`. Inside Pharos `willPay`:

- Reading `block.timestamp` or `block.number` introduces block-context nondeterminism.
- Mempool latency causes borderline timestamp expirations to fail unpredictably between off-chain simulation and block inclusion.

**FirewallSponsor replaces time-based expiry with deterministic sender nonce windows** (`[nonceFrom, nonceUntil]`) plus per-sender revocable epochs (`senderEpoch[sender]`):

- `ctx.nonce` is already a first-class field of `ISponsor.PaymentContext`.
- Account nonces are strictly monotonic and known deterministically before signing.
- Zero block-environment opcodes are read inside `willPay`.

---

## 2. Packed Binary Layout (`158` Bytes, Big-Endian)

Vouchers are delivered in `ctx.payerData` as a fixed-length **158-byte** big-endian binary blob.

`sender`, `target`, and `selector` are **intentionally omitted** from `payerData` and sourced directly from `PaymentContext` (`ctx.sender`, `ctx.calls[0].to`, `bytes4(ctx.calls[0].data[:4])`) when computing the EIP-712 digest.

| Byte Offset | Size (Bytes) | Field | Solidity Type | Validation Rule | Failure `Reason` |
|---|---|---|---|---|---|
| `0` | `1` | `version` | `uint8` | Must equal `0x01` (and total length `== 158`) | `VoucherMalformed` (`13`) |
| `1..8` | `8` | `nonceFrom` | `uint64` | `nonceFrom <= nonceUntil` and `nonceFrom <= ctx.nonce` | `NonceOutsideWindow` (`15`) |
| `9..16` | `8` | `nonceUntil` | `uint64` | Inclusive upper bound: `ctx.nonce <= nonceUntil` | `NonceOutsideWindow` (`15`) |
| `17..20` | `4` | `epoch` | `uint32` | Must equal `senderEpoch[ctx.sender]` | `VoucherEpochRevoked` (`14`) |
| `21..28` | `8` | `maxGasLimit` | `uint64` | `maxGasLimit > 0` and `ctx.gasLimit <= maxGasLimit` | `VoucherLimits` (`16`) |
| `29..44` | `16` | `maxFeePerGas` | `uint128` | `ctx.maxFeePerGas <= maxFeePerGas` | `VoucherLimits` (`16`) |
| `45..60` | `16` | `budgetWei` | `uint128` | `budgetWei > 0` and `voucherSpent + reserveWei <= budgetWei` | `VoucherLimits` (`16`) / `VoucherBudgetExhausted` (`19`) |
| `61..92` | `32` | `dataHash` | `bytes32` | `bytes32(0)` = wildcard (any calldata passing rule); else must equal `keccak256(c.data)` | `DataHashMismatch` (`17`) |
| `93..124` | `32` | `r` | `bytes32` | `r != bytes32(0)` | `BadSignature` (`18`) |
| `125..156` | `32` | `s` | `bytes32` | `0 < uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0` | `BadSignature` (`18`) |
| `157` | `1` | `v` | `uint8` | Must be `27` or `28` | `BadSignature` (`18`) |
| **Total** | **158** | | | | |

> [!NOTE]
> If `ctx.payerData.length == 0` in `VOUCHER_ONLY` or `BUDGET_AND_VOUCHER` mode, evaluation stops immediately with `Reason.VoucherMissing (12)` before inspecting byte `0`. Any non-zero length other than `158`, or any `version != 0x01`, returns `Reason.VoucherMalformed (13)`.

---

## 3. EIP-712 Domain & Struct Specification

### EIP-712 Domain

```text
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
```

| Domain Field | Value |
|---|---|
| `name` | `"FirewallSponsor"` |
| `version` | `"1"` |
| `chainId` | `block.chainid` (`688689` on Pharos Atlantic Testnet) |
| `verifyingContract` | Deployed `FirewallSponsor` contract address |

### `Voucher` Primary Type

```text
Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)
```

### Struct Hash, Digest, and `voucherId`

```solidity
bytes32 structHash = keccak256(
    abi.encode(
        VOUCHER_TYPEHASH,
        sender,       // ctx.sender
        target,       // ctx.calls[0].to
        selector,     // bytes4(ctx.calls[0].data[:4])
        dataHash,
        nonceFrom,
        nonceUntil,
        epoch,
        maxGasLimit,
        maxFeePerGas,
        budgetWei
    )
);

bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR(), structHash));
bytes32 voucherId = digest;
```

Both off-chain issuers and on-chain tests can verify parity using the contract's `DOMAIN_SEPARATOR()` and `voucherDigest(sender, target, selector, VoucherData)` view helpers.

---

## 4. Why Omitting `(sender, target, selector)` Prevents Cross-Context Replay by Construction

In `payerData`, the 158 bytes do **not** encode `sender`, `target`, or `selector`:

1. **44 bytes saved per transaction**: Reduces `0x53` calldata footprint by `20 + 20 + 4 = 44` bytes on every sponsored call.
2. **Impossible to decouple signature from execution context**: During verification, `FirewallSponsor` hashes `ctx.sender`, `ctx.calls[0].to`, and `bytes4(ctx.calls[0].data[:4])` straight from the Pharos execution context into `structHash`.
   - If User B steals User A's 158-byte `payerData`, `ctx.sender` changes $\implies$ `structHash` changes $\implies$ `digest` changes $\implies$ `ecrecover` recovers an unrelated address not in `issuers` $\implies$ `Reason.BadSignature (18)`.
   - If User A replays a `ReferenceApp.ping()` voucher against `ReferenceApp.run(1)` or another contract, `selector` or `target` changes $\implies$ `digest` changes $\implies$ `Reason.BadSignature (18)`.
   - If a voucher signed on Atlantic (`688689`) or for a previous `FirewallSponsor` deployment is replayed elsewhere, `DOMAIN_SEPARATOR` changes $\implies$ `Reason.BadSignature (18)`.

---

## 5. Nonce-Window Lifecycle & Operational Edge Cases

### 5.1 Window Sizing

A session voucher grants sponsorship across any sender nonces satisfying `nonceFrom <= ctx.nonce <= nonceUntil` (up to `v.budgetWei` total reserved gas).

- `config.atlantic.json` sets `defaultVoucherWindowSize = 20` (for example, if a user's current nonce is `5`, mint `[5, 24]`).
- **One-shot voucher**: Set `nonceFrom == nonceUntil == currentNonce` to restrict the voucher to a single exact nonce.
- **Session voucher**: Larger windows reduce issuer round-trips; smaller windows bound exposure if a user leaves a session idle.

### 5.2 Declined `0x53` Transactions & Self-Paid Transactions Consume Nonces

On Pharos Atlantic `v0.19.0`:

- A **declined** `0x53` transaction is included on-chain (`status = 0x0`) and **increments `sender`'s nonce by 1**.
- Any **standard self-paid transaction** (`0x0`/`0x2`) sent by the user also increments `sender`'s nonce by 1.

This naturally narrows the remaining nonces inside `[nonceFrom, nonceUntil]`. This behavior is **fail-closed**: a user can never extend a window beyond `nonceUntil`. Issuers should:

- Size session windows with comfortable headroom (e.g., 10–20 nonces) if users may send occasional self-paid or declined calls.
- Query `eth_getTransactionCount(sender, "latest")` before re-issuing once a user nears `nonceUntil`.

### 5.3 Instant Revocation via `senderEpoch`

If a user's session device is compromised or an operator needs to revoke all outstanding vouchers for a specific user immediately:

- Owner or Operator calls `bumpSenderEpoch(account)`.
- `senderEpoch[account]` increments by `1` and emits `SenderEpochBumped(account, newEpoch)`.
- Every previously signed voucher for `account` immediately fails Step 13c with `Reason.VoucherEpochRevoked (14)`—**without affecting any other user's vouchers or writing any shared global slot**.

### 5.4 Issuer Key Rotation & Emergency Revocation

- Owner calls `setIssuer(newIssuer, true)` before rotating off-chain signing keys, then `setIssuer(oldIssuer, false)` once old sessions expire or immediately in an incident.
- Disabling an issuer immediately invalidates every voucher signed by that key (`Reason.BadSignature (18)`), while `BUDGET_ONLY` rules continue operating uninterrupted.

### 5.5 Exact-Call `dataHash` Mode vs. Wildcard Session Mode

| `dataHash` Value | Mode | Behavior |
|---|---|---|
| `0x0000...0000` (`bytes32(0)`) | **Rule-guarded session** | Any calldata for `(target, selector)` that passes the on-chain `Rule` (`minDataLen`, `maxDataLen`, `ArgCheck[]`) is accepted within the nonce window and budget. |
| `keccak256(calldata)` | **Exact-call lock** | Only the exact byte-for-byte calldata whose Keccak-256 hash matches `dataHash` is accepted (`Reason.DataHashMismatch (17)` otherwise). Recommended when guarding dynamic ABI arguments (`bytes`, `string`, arrays) or high-risk one-shot operations. |

### 5.6 Idempotent Re-Issuance of Identical Voucher Parameters

Because `voucherId = digest` depends solely on `(domainSeparator, sender, target, selector, dataHash, nonceFrom, nonceUntil, epoch, maxGasLimit, maxFeePerGas, budgetWei)`—and **not** on `(r, s, v)` or signing timestamp:

- Re-signing the exact same voucher parameters produces the **exact same `voucherId`**.
- Both copies share the **exact same `voucherSpent[sender][voucherId]` slot**, so accidental duplicate issuance **cannot double-spend** the voucher's `budgetWei`.
- To intentionally grant additional voucher budget to a user whose voucher is exhausted, change at least one signed field (e.g., advance `nonceFrom`/`nonceUntil`, increase `budgetWei`, or bump `epoch`).

### 5.7 Multi-Transaction Spend Accounting

Each approved transaction under a voucher adds worst-case reservation:

$$\text{reserveWei} = \text{uint256}(\text{ctx.gasLimit}) \times \text{ctx.maxFeePerGas}$$

to `voucherSpent[ctx.sender][voucherId]`. The contract checks:

```solidity
reserveWei > v.budgetWei || voucherSpent[ctx.sender][digest] > uint256(v.budgetWei) - reserveWei
```

before approving (`Reason.VoucherBudgetExhausted (19)` if exceeded). Because `willPay` reserves `gasLimit * maxFeePerGas` rather than actual `gasUsed * effectiveGasPrice`, callers should pass realistic `gasLimit` estimates (the CLI uses `estimateGas * 1.2` via `estimateBufferBps = 12000`) to maximize the number of calls fitting inside `v.budgetWei`.

---

## 6. Off-Chain Minting with `npm run issuer`

The issuer CLI (`cli/src/issuer.ts`) uses `PRIVATE_KEY_ISSUER` (an EOA that needs **0 PROS** on-chain) to sign 158-byte EIP-712 session vouchers offline or with live RPC nonce/epoch lookup.

```bash
# Inspect all supported CLI flags and defaults
npm run issuer -- --help

# Example: mint a session voucher for Account A calling ReferenceApp.run(uint256)
# (Queries current on-chain nonce & senderEpoch if omitted, outputs 158-byte hex payerData + digest)
npm run issuer -- issue \
  --sender <SENDER_ADDRESS> \
  --target 0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983 \
  --selector 0xa444f5e9 \
  --nonce-from 0 \
  --nonce-until 19 \
  --max-gas 280000 \
  --max-fee-gwei 20 \
  --budget-pros 0.01

# Inspect and verify any 158-byte voucher hex
npm run issuer -- inspect --payer-data 0x01... --sender <SENDER_ADDRESS>

# Emergency revocation via bumpSenderEpoch (dry-run until --broadcast)
npm run issuer -- revoke --sender <SENDER_ADDRESS> --broadcast
```

> [!TIP]
> You can verify any minted voucher against the live `FirewallSponsor` contract without spending gas by checking `FirewallSponsor.voucherDigest(...)` and simulating the full `PaymentContext` through `FirewallSponsor.checkPayment(ctx)`.

# Pharos Atlantic `v0.19.0` Fee-Attribution Forensics & Ledger

This document defines the exact on-chain forensic rules used by **FirewallSponsor** (`cli/src/forensics.ts` and `npm run verify`) to prove **who actually paid gas** (`sponsor` vs. `sender`) for every transaction on **Pharos Atlantic Testnet (`v0.19.0`, Chain ID `688689`)**, followed by the live verification ledger.

> **Ledger Status: `[PENDING LIVE BROADCAST]`** — Live rows below are placeholders until `npm run verify -- --broadcast --write-proof` runs against Pharos Atlantic. No fabricated transaction hashes or balances appear in this document.

---

## 1. Why Receipt `payer` and Shared Vault Balance CANNOT Be Trusted Alone

Two common shortcuts produce **false fee-attribution conclusions** on Pharos Atlantic `v0.19.0`:

1. **Do NOT trust `receipt.payer` (or `tx.payer`)**:
   - In a `0x53` transaction receipt, the `payer` metadata field mirrors the sponsor address declared in the signed `0x53` transaction envelope—**not** the outcome of `willPay`.
   - When `FirewallSponsor.willPay` returns `false` on Atlantic `v0.19.0`, the node still includes the receipt with `status = 0x0` and may still report the sponsor's address in `receipt.payer`, even though **`ctx.sender` paid 100% of the gas fee**.
   - `cli/src/forensics.ts` explicitly ignores `receipt.payer` for fee attribution (logging it only as `receiptPayerIgnored`).

2. **Do NOT rely on `SponsorRegistry.lockedBalanceOf(sponsor)` alone**:
   - Shared sponsors (such as `ChallengeSponsor`) serve concurrent traffic across many users in the same or adjacent blocks, making vault-level balance deltas noisy and non-attributable to a single transaction.
   - Even for a dedicated sponsor, vault balance alone cannot distinguish an `APPROVED_REVERTED` call from an `APPROVED_SUCCESS` call or explain *why* a `status = 0x0` transaction failed.

### Authoritative Multi-Signal Proof Method

Every transaction in `evidence/*.json` is classified strictly from **block-pinned on-chain observables** captured at exact blocks `[blockNumber - 1, blockNumber]`:

1. **Sender native balance delta**:
   $$\Delta_{\text{sender}} = \text{balance}(\text{sender}, \text{block}) - \text{balance}(\text{sender}, \text{block} - 1)$$
   compared against $-\text{actualGasFeeWei} = -(\text{gasUsed} \times \text{effectiveGasPrice})$ (with `tx.value = 0`).
2. **Sponsor approval event in `receipt.logs` (decoded strictly by `topic0`)**:
   - `FirewallSponsor`: `Sponsored(address indexed sender, uint64 indexed nonce, bytes32 indexed ruleKey, uint256 reserveWei, bytes32 voucherId)`
   - `ChallengeSponsor`: `QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei)`
   - Because Pharos commits `willPay` state & logs **if and only if** `willPay` returns canonical `true`—and **retains** them even when the target call subsequently reverts—the presence or absence of the sponsor approval log cleanly separates `APPROVED_REVERTED` from `DECLINED`.
3. **Sponsor per-sender accounting delta** at `[blockNumber - 1, blockNumber]`:
   - `remainingBudgetWei(sender)` (or `ChallengeSponsor.remainingQuotaWei(sender)`) and/or `voucherSpent(sender, voucherId)` changes by `reserveWei` on approval and `0` on decline.
4. **Pre-send deterministic decision oracle**:
   - `FirewallSponsor.checkPayment(ctx)` executed via `eth_call` at the pre-send block records the exact `(Reason, reasonCode, failedArgIndex)` explaining every policy approval or decline.

---

## 2. Spec vs. Pharos Atlantic `v0.19.0` Decline Behavior

> [!IMPORTANT]
> Reviewers and integrators must be aware of a key behavioral distinction between the abstract `0x53` sponsorship specification and live **Pharos Atlantic `v0.19.0`**:
>
> - **Conceptual EIP / abstract specification**: Treats a `willPay` return of `false` (or revert/OOG in `willPay`) as an invalid transaction that is rejected prior to inclusion (producing **no** on-chain receipt).
> - **Pharos Atlantic `v0.19.0` live network behavior**: A `0x53` transaction whose `willPay` returns `false` (or reverts/OOGs) **is included on-chain with `status = 0x0`**:
>   - The `willPay` frame rolls back completely (zero sponsor state mutations, **no** `Sponsored` / `QuotaReserved` log emitted).
>   - The target call (`ctx.calls[0]`) is **not** executed.
>   - The node **charges `gasUsed * effectiveGasPrice` directly to `ctx.sender`** (`senderDelta == -actualGasFeeWei`), while the sponsor vault pays **0**.
>   - (This is why Challenge Accounts A, B, and C each hold a small PROS balance such as `~0.02 PROS` to cover declined negative probes.)
> - Transactions failing pre-execution admission checks (e.g., invalid signature, non-ERC-165 sponsor, sponsor below `SponsorRegistry` water level, pending vault exit, malformed RLP, nonce too low) are rejected at the RPC/mempool layer with no receipt (`REJECTED_BEFORE_INCLUSION`).

---

## 3. Transaction Classification Matrix

| Classification | Tx Type | Receipt Status | Approval Log (`Sponsored` / `QuotaReserved`) | Sender Balance Delta (`value = 0`) | Sponsor Budget / Voucher Delta | `feeBearer` | Forensic Meaning |
|---|---|---|---|---|---|---|---|
| **`APPROVED_SUCCESS`** | `0x53` | `0x1` | **Present** | `0` | `-reserveWei` / `+reserveWei` | `sponsor` | `willPay` returned `true`, target call succeeded, sponsor paid gas. |
| **`APPROVED_REVERTED`** | `0x53` | `0x0` | **Retained** | `0` | `-reserveWei` / `+reserveWei` | `sponsor` | `willPay` returned `true` (logs & writes persisted), target call subsequently reverted, **sponsor still paid gas**. |
| **`DECLINED`** | `0x53` | `0x0` | **Absent** | `-(gasUsed * effectiveGasPrice)` | `0` | `sender` | `willPay` returned `false` (frame rolled back), target call skipped; Atlantic `v0.19.0` included `status=0x0` and **sender paid gas**. |
| **`SELF_PAID_STANDARD_TX`** | `0x0` / `0x2` | `0x1` or `0x0` | Absent | `-(gasUsed * effectiveGasPrice)` (`- value` if `0x1`) | `0` | `sender` | Standard non-`0x53` transaction (admin setup or self-paid baseline). |
| **`REJECTED_BEFORE_INCLUSION`** | `0x53` | *(no receipt)* | N/A | `0` | `0` | `unknown` *(none charged)* | Rejected by RPC/mempool prior to block inclusion (e.g., below vault water level, bad RLP, invalid nonce). |

Operational harness classifications (never mixed with on-chain receipts):
- **`DRY_RUN_PREVIEW`**: Simulated locally / via `eth_call` (`checkPayment`) without `--broadcast`; zero transactions sent.
- **`INCONCLUSIVE_TIMEOUT`**: Broadcast transaction whose receipt was not observed within `receiptTimeoutSeconds` (`90s`); requires manual follow-up before claiming any attribution.

---

## 4. Live Fee-Attribution Ledger (`[PENDING LIVE BROADCAST]`)

> This table is populated automatically by `npm run verify -- --broadcast --write-proof` from `evidence/*.json`. Every cell below remains `[PENDING LIVE BROADCAST]` until executed on Pharos Atlantic (`688689`).

| Case ID | Sponsor | Sender | Tx Hash | Block | Type | Status | Gas Used | Eff. Gas Price (wei) | Actual Fee (wei) | Sender Delta (wei) | Approval Log | Sponsor Budget Delta (wei) | Fee Bearer | Classification | Decision Reason |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `CTRL-B` | `ChallengeSponsor` | Account B | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | Control baseline (expected `APPROVED_SUCCESS`) |
| `BASELINE-B1-run0` | `ChallengeSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | Baseline `run(0)` without firewall (expected `APPROVED_REVERTED`, sponsor pays) |
| `B1-firewall-run0` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | Firewall `run(0)` (expected `DECLINED`, `ArgRuleFailed` = 10, sender pays) |
| `A1` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A1b` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A2` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A3` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A4` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A5` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A6` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `A7` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `B2` | `FirewallSponsor` | Account A | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |
| `B3` | `FirewallSponsor` | Account C | `[PENDING LIVE BROADCAST]` | `[PENDING]` | `0x53` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING LIVE BROADCAST]` |

---

## 5. Evidence Artifact Schema Reference

Every row above corresponds 1:1 to a deterministic JSON artifact saved under `evidence/<case>.json` conforming to [SPEC_FREEZE.md](SPEC_FREEZE.md) Section 6 (`case`, `family`, `sponsor`, `sender`, `txHash`, `blockNumber`, `type`, `status`, `gasLimit`, `gasUsed`, `effectiveGasPrice`, `actualGasFeeWei`, `decision`, `senderBalance`, `sponsorBudget`, `sponsoredLog`, `feeBearer`, `classification`, `explorer`).

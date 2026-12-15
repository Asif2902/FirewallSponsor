# FirewallSponsor — Pharos Atlantic Track 1 Custom `willPay` Policy Contract

**FirewallSponsor** is a deterministic, parallel-execution-safe native gas sponsorship contract (`tx type 0x53`) built for **Pharos Atlantic Testnet (`v0.19.0`, Chain ID `688689`)**.

It solves two foundational problems in native gas sponsorship:

1. **Calldata Revert-Draining (`Calldata Revert Firewall`)**: On Pharos `0x53` transactions, `ISponsor.willPay` executes *before* the target call and its state changes persist even if the target call later reverts. Naive sponsors (such as `ChallengeSponsor`) approve malformed calls like `ReferenceApp.run(0)` that are guaranteed to revert, burning sponsor gas for zero useful work. FirewallSponsor enforces per-`(target, selector)` calldata length bounds and static 32-byte argument predicates inside `willPay`, declining provably bad calls *before* sponsorship so the sponsor pays **0** and the sender bears the declined-tx gas fee.
2. **Deterministic Session Authorization (`Nonce-Window EIP-712 Session Vouchers`)**: Because `willPay` must remain strictly deterministic and cannot depend on `block.timestamp` or `block.number`, FirewallSponsor replaces wall-clock expirations with **158-byte packed EIP-712 vouchers bound to sender nonce windows (`[nonceFrom, nonceUntil]`)** and per-sender revocable epochs (`senderEpoch[sender]`), while implicitly hashing `(ctx.sender, ctx.calls[0].to, selector)` straight from `PaymentContext`.

> [!NOTE]
> `FirewallSponsor` is live, Sourcify-verified (`exact_match`), funded with `405.0 PROS` in `SponsorRegistry` (`20 gwei` cap), and fully evidenced on Pharos Atlantic (`0x774453B7A832c83a1BD4adB4ca1e332107432A8f`). See [SUBMISSION_PROOF.md](SUBMISSION_PROOF.md), [FEE_ATTRIBUTION.md](FEE_ATTRIBUTION.md), and `evidence/*.json` for all 17 verified on-chain receipts.

---

## Architecture Overview

```mermaid
flowchart TD
    Issuer["Off-Chain Voucher Issuer (0 PROS)"] -->|"158-byte EIP-712 payerData"| Sender["User EOA (0x53 Tx)"]
    Admin["Owner / Operator"] -->|"setRule, grantBudget, bumpSenderEpoch, setPaused"| Sponsor["FirewallSponsor (ISponsor 0x1e0cf379)"]
    Admin -->|"setVaultMaxGasPrice, fundAndLock, exit"| Registry["SponsorRegistry Vault (0x6971...f6c5)"]

    Sender -->|"Type 0x53 Signed Tx"| Node["Pharos Atlantic v0.19.0 Node"]
    Node -->|"1. ERC-165 & Vault Water-Level Check"| Registry
    Node -->|"2. willPay(PaymentContext)"| Sponsor

    subgraph Policy["Deterministic _evaluate Pipeline (Zero Shared Writes)"]
        S1["Envelope & Rule Lookup (paused, chainId, 1 call, value=0)"]
        S2["Gas/Fee Caps & Calldata Length Bounds"]
        S3["Calldata Revert Firewall (ArgRules 8 Ops)"]
        S4["Per-Sender Budget and/or 158B EIP-712 Voucher"]
        S1 --> S2 --> S3 --> S4
    end

    Sponsor --> Policy
    Policy -->|"true: emit Sponsored + update sender-local slot(s)"| Target["Target Contract (e.g. ReferenceApp)"]
    Policy -->|"false: rollback willPay frame (Sponsor pays 0)"| Decline["Status 0x0 Included (Sender Pays Gas)"]
```

---

## Transaction Lifecycle (`0x53` on Pharos Atlantic `v0.19.0`)

```mermaid
sequenceDiagram
    participant U as Sender EOA
    participant N as Pharos Node (Atlantic v0.19.0)
    participant F as FirewallSponsor
    participant R as SponsorRegistry
    participant T as Target Contract (e.g. ReferenceApp)

    U->>N: Submit Type 0x53 Tx (to, data, gasLimit, maxFeePerGas, payerData)
    N->>R: Verify ERC-165 (0x1e0cf379), lockedBalance >= water level, no pending exit
    N->>F: willPay(PaymentContext) [msg.sender == ctx.sender]
    F->>F: Guard ctx.sender == msg.sender & run _evaluate(ctx)

    alt Policy Approved (Reason.Approved == 0)
        F->>F: Update sender-local budgetWei and/or voucherSpent
        F-->>N: Emit Sponsored(...) & return true
        N->>T: Execute ctx.calls[0]
        alt Target Call Succeeds
            T-->>N: Status 0x1
            N->>R: Debit actual gasUsed * effectiveGasPrice from Sponsor Vault
            Note over U,R: APPROVED_SUCCESS — Sender delta = 0, Sponsor pays gas
        else Target Call Reverts (State-Dependent Revert)
            T-->>N: Status 0x0 (Sponsored log & willPay writes RETAINED)
            N->>R: Debit actual gasUsed * effectiveGasPrice from Sponsor Vault
            Note over U,R: APPROVED_REVERTED — Sender delta = 0, Sponsor pays gas (bounded by caps)
        end
    else Policy Declined (e.g. ArgRuleFailed on run(0))
        F-->>N: Return false (entire willPay frame rolled back, NO Sponsored log)
        Note over N,T: Target call skipped; Atlantic v0.19.0 includes receipt status 0x0
        N->>U: Charge gasUsed * effectiveGasPrice to Sender EOA
        Note over U,R: DECLINED — Sponsor pays 0, Sender pays gas
    end
```

---

## Honest Firewall Scope

FirewallSponsor is intentionally strict about what a deterministic, external-call-free `willPay` hook **can** and **cannot** prevent:

| Revert Category | Examples | Caught Before Sponsorship in `willPay`? | Who Pays Gas? | How FirewallSponsor Handles It |
|---|---|---|---|---|
| **Calldata-Provable Reverts** | `ReferenceApp.run(0)`, out-of-range amounts, zero `address(0)`, dirty upper-96-bit ABI addresses, dirty `bool` (`>= 2`), truncated/padded calldata, wrong bitflags, mismatched exact `dataHash`, non-zero `msg.value`, multi-call batches | **Yes** (`Reason.ArgRuleFailed`, `CalldataLength`, `NonZeroValue`, `NotSingleCall`, `DataHashMismatch`) | **Sender** (`DECLINED`, sponsor pays `0`) | Blocked deterministically via `minDataLen`/`maxDataLen`, `ArgRules` (8 operators), and optional `voucher.dataHash` before approval. |
| **Policy & Abuse Bounds** | Excessive `gasLimit`, inflated `maxFeePerGas`, unallowlisted `(target, selector)`, revoked epoch, expired nonce window, forged/malleable ECDSA signature, exhausted budget | **Yes** (`GasCapExceeded`, `FeeCapExceeded`, `NoRule`, `NonceOutsideWindow`, `VoucherEpochRevoked`, `BadSignature`, `NoBudget`, `VoucherBudgetExhausted`) | **Sender** (`DECLINED`, sponsor pays `0`) | Enforced in fail-fast order inside `_evaluate` prior to `ecrecover` and state updates. |
| **State-Dependent Reverts** | Target ERC-20 insufficient balance/allowance, AMM slippage/liquidity exhaustion, target contract paused, on-chain deadline expired in target storage, duplicate business-logic claim, dynamic array contents (unless pinned via `dataHash`) | **No** (explicitly **out of scope** for pure deterministic `willPay` — external `CALL`/`STATICCALL` reads are forbidden) | **Sponsor** (`APPROVED_REVERTED`, bounded) | Blast radius is strictly bounded economically by per-rule `maxGas`, `maxFeePerGas`/`globalMaxFeePerGas`, per-sender `budgetWei[sender]`, per-voucher `v.budgetWei`, plus instant `bumpSenderEpoch` / `revokeBudget` / `setPaused(true)`. |

---

## Key Protocol Design Highlights

- **Pharos Atlantic `v0.19.0` Native Interface**: Implements the exact 8-field `ISponsor.willPay(PaymentContext)` (`0x1e0cf379`) and ERC-165 (`supportsInterface(0x01ffc9a7)` + `supportsInterface(0x1e0cf379)`).
- **Zero Shared-Slot Writes in `willPay` (Parallel Execution Safe)**:
  - `BUDGET_ONLY` (`0`): writes **1** sender-local slot (`budgetWei[msg.sender]`).
  - `VOUCHER_ONLY` (`1`): writes **1** sender-local slot (`voucherSpent[msg.sender][voucherId]`).
  - `BUDGET_AND_VOUCHER` (`2`): writes **2** sender-local slots (`budgetWei[msg.sender]` + `voucherSpent[msg.sender][voucherId]`).
  - Distinct senders ($S_1 \neq S_2$) have completely disjoint write sets—zero cross-user contention on Pharos's parallel EVM.
- **100% Deterministic `willPay`**: Zero reads of `block.timestamp`, `block.number`, `blockhash`, `prevrandao`, or `coinbase`, and zero external contract calls (only pure `ecrecover` precompile `0x01`).
- **Off-Chain Simulation Parity**: `checkPayment(ctx)` shares the exact internal `_evaluate(ctx)` pipeline as `willPay` (without the `msg.sender` restriction) and returns `(Reason, failedArgIndex, reserveWei, ruleKey, voucherId)`.
- **Three Authorization Modes**: Flexible per-`(target, selector)` selection of `BUDGET_ONLY`, `VOUCHER_ONLY`, or `BUDGET_AND_VOUCHER`.
- **Safe-By-Default Deployment & Role Separation**: Deploys `paused = true`, separates cold `owner` (rules, issuers, vault lock/exit/sweep) from hot `operator` (budgets, epoch bumps, emergency pause) and zero-balance off-chain `issuer`.
- **Paris EVM Target**: Compiled with Solidity `0.8.24`, `evm_version = "paris"`, optimizer `200` runs for maximum compatibility across Atlantic nodes and fork tooling.

---

## Quickstart & Reproducibility Commands

All write-capable CLI scripts (`deploy`, `verify`) run in **DRY-RUN mode by default** and never transmit transactions unless `--broadcast` is explicitly supplied.

### 1. Install Dependencies & Configure Environment

```bash
npm install
cp .env.example .env
# Populate testnet-only keys in .env (NEVER commit .env or use mainnet keys)
```

### 2. Build & Test Smart Contracts (Local & Real Atlantic Fork)

```bash
# Compile contracts (solc 0.8.24, evm_version = paris)
npm run build:contracts

# Run Foundry tests locally
npm run test:contracts

# Run full Foundry test suite against live Pharos Atlantic RPC fork
npm run test:contracts:fork
```

### 3. Typecheck & Test TypeScript CLI / Forensics Engine

```bash
npm run typecheck
npm run test:cli
```

### 4. Preflight, Deploy, Mint Vouchers & Verify on Pharos Atlantic

```bash
# Check RPC connectivity, account balances/nonces, official contracts & vault status
npm run preflight

# Dry-run deployment preview (no tx sent)
npm run deploy -- deploy

# Broadcast deployment to Pharos Atlantic (Chain ID 688689)
npm run deploy -- deploy --broadcast

# Configure ReferenceApp.run(n >= 1) firewall rule & budgets (add --broadcast when ready)
npm run deploy -- configure-reference --auth-mode=both
npm run deploy -- grant-budgets

# Mint a 158-byte EIP-712 nonce-window session voucher off-chain (uses PRIVATE_KEY_ISSUER)
npm run issuer -- --help

# Dry-run the full Track 1 verification & boundary evidence suite
npm run verify

# Broadcast live Track 1 verification suite and auto-populate proof/ledger tables
npm run verify -- --broadcast --write-proof
```

### 5. Mandatory Pre-Commit Secret Scan

```bash
npm run scan:secrets
```

---

## Pharos Atlantic Official Contract Addresses (`Chain ID 688689`)

| Contract | Address | Notes |
|---|---|---|
| `SponsorRegistry` | `0x6971878d08a820dcd2ac83a879752788ade4f6c5` | Native vault locking, water-level `maxGasPrice`, delayed withdrawal exits |
| `ChallengeSponsor` | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` | Official Track 1 baseline sponsor (emits `QuotaReserved`) |
| `ReferenceApp` | `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983` | `run(uint256)` = `0xa444f5e9` (reverts on `0`), `ping()` = `0x5c36b186` |
| `FaucetSponsor` | `0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356` | Official Atlantic faucet sponsor |
| `TargetedSponsor` | `0x78e4F60a08118F57b63f063bAC296cC38a4adA66` | Official Atlantic targeted sponsor example |
| **`FirewallSponsor`** | [`0x774453B7A832c83a1BD4adB4ca1e332107432A8f`](https://atlantic.pharosscan.xyz/address/0x774453B7A832c83a1BD4adB4ca1e332107432A8f) | Live & [Sourcify `exact_match`](https://repo.sourcify.dev/688689/0x774453B7A832c83a1BD4adB4ca1e332107432A8f), `405 PROS` locked @ `20 gwei` cap, `ReferenceApp.run(n >= 1)` active |

Network defaults (`config.atlantic.json`):
- **RPC**: `https://atlantic.dplabs-internal.com` (public limit: `500 req / 5 min`, `64` pending tx/account, `1000` blocks max `eth_getLogs`)
- **Explorer**: `https://atlantic.pharosscan.xyz`

---

## Repository Layout

```text
FirewallSponsor/
├── README.md                  # Track 1 overview, architecture, honest scope, quickstart
├── SPEC_FREEZE.md             # Frozen cross-component contract, voucher, CLI & JSON schema spec
├── FEE_ATTRIBUTION.md         # Atlantic v0.19.0 fee-attribution rules, matrix & live ledger
├── SUBMISSION_PROOF.md        # Track 1 reviewer proof packet template (populated via --write-proof)
├── config.atlantic.json       # Pharos Atlantic network, official contracts, policy & gas defaults
├── .env.example               # Environment template (never commit real .env)
├── package.json               # Root scripts (build, fork tests, CLI, preflight, deploy, verify, scan)
├── contracts/
│   ├── foundry.toml           # solc 0.8.24, evm_version = paris, optimizer 200
│   ├── src/                   # ISponsor.sol, IFirewallSponsor.sol, FirewallSponsor.sol, lib/{ArgRules,VoucherLib}.sol
│   ├── script/                # Deploy.s.sol
│   └── test/                  # Fork unit, voucher, fuzz & invariant tests
├── cli/
│   ├── src/                   # preflight, deploy, issuer, verify, forensics, secret-scan, 0x53 tx builder
│   └── test/                  # Offline unit tests for encoding, vouchers, forensics & secret scanning
├── docs/
│   ├── DESIGN.md              # Architecture, parallel write-set analysis, evaluation order & vault lifecycle
│   ├── RULES.md               # Rule/AuthMode/ArgCheck/Op reference, ABI guidance & Reason 0..20 table
│   ├── VOUCHERS.md            # 158-byte wire format, EIP-712 domain, nonce windows & revocation guide
│   └── THREAT_MODEL.md        # Trust boundaries, role separation & 14-vector security threat matrix
└── evidence/                  # Deterministic per-case JSON evidence records generated by verify
```

---

## Documentation Index

- [SPEC_FREEZE.md](SPEC_FREEZE.md) — Frozen constants, 158-byte voucher layout, evaluation order & evidence JSON schema
- [docs/DESIGN.md](docs/DESIGN.md) — Storage layout, parallel write-set proof, `checkPayment` parity & `SponsorRegistry` math
- [docs/RULES.md](docs/RULES.md) — Complete `Rule`, `AuthMode`, `ArgCheck`, `Op` operators, ABI rules & `Reason` (`0..20`) table
- [docs/VOUCHERS.md](docs/VOUCHERS.md) — EIP-712 nonce-window session vouchers, edge cases & `npm run issuer` usage
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Security threat matrix, mitigations & operator checklist
- [FEE_ATTRIBUTION.md](FEE_ATTRIBUTION.md) — Pharos Atlantic `v0.19.0` fee-attribution forensics & ledger
- [SUBMISSION_PROOF.md](SUBMISSION_PROOF.md) — Track 1 submission proof & boundary evidence report

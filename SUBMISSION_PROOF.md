# FirewallSponsor — Track 1 Submission Proof Packet

> **Proof Status: Deployed & Sourcify-Verified — Live Boundary Runs `[PENDING VAULT FUNDING & A/B/C ADDRESS PACK]`**
>
> `FirewallSponsor` is live and source-verified (`exact_match`) on Pharos Atlantic Testnet (`v0.19.0`, Chain ID `688689`) with the `ReferenceApp.run(n >= 1)` rule and `20 gwei` `SponsorRegistry` gas-price cap configured (paused awaiting Track 1 vault funding). Live boundary receipts below remain marked **`[PENDING LIVE RUN]`** until vault funding and A/B/C verification (`npm run verify -- --broadcast --write-proof`) complete.
>
> Zero fabricated hashes, fake addresses, or simulated receipts are included.

---

## 1. Deployment Metadata

| Field | Value |
|---|---|
| **Network** | Pharos Atlantic Testnet (`v0.19.0`) |
| **Chain ID** | `688689` |
| **Native Token** | `PROS` |
| **Transaction Type** | `0x53` |
| **`FirewallSponsor` Address** | `0x774453B7A832c83a1BD4adB4ca1e332107432A8f` |
| **Deployment Tx Hash** | [`0xb273f79f1703c4b59a2f26a560ecfc5dcf484570f3fc9dc8680aa731e238a031`](https://atlantic.pharosscan.xyz/tx/0xb273f79f1703c4b59a2f26a560ecfc5dcf484570f3fc9dc8680aa731e238a031) |
| **Deployment Block** | `34577209` (`gasUsed: 3,470,597`) |
| **Explorer & Verified Source** | [PharosScan](https://atlantic.pharosscan.xyz/address/0x774453B7A832c83a1BD4adB4ca1e332107432A8f) · [Sourcify `exact_match`](https://repo.sourcify.dev/688689/0x774453B7A832c83a1BD4adB4ca1e332107432A8f) |
| **Git Commit Hash** | *(updated after final evidence commit)* |
| **Compiler Profile** | `solc 0.8.24`, `evm_version = "paris"`, `optimizer = true`, `optimizer_runs = 200` |
| **ERC-165 Probe (`0x01ffc9a7`)** | `true` *(verified live on-chain at block `34577263`)* |
| **ISponsor Probe (`0x1e0cf379`)** | `true` *(verified live on-chain; `0xffffffff == false`)* |
| **Official `SponsorRegistry`** | `0x6971878D08a820dCd2ac83a879752788aDE4F6C5` |
| **Official `ChallengeSponsor`** | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` |
| **Official `ReferenceApp`** | `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983` (`run(uint256)` = `0xa444f5e9`, `ping()` = `0x5c36b186`) |

### Deployed Roles & Policy Configuration

| Parameter | Value |
|---|---|
| `owner()` | `0x7d9Cb2994D86B6a4e65761B5d81DADa69ce54a7f` |
| `operator()` | `0x5124f65c2F26Df400B41167103Df610Adc722a07` |
| Active Voucher Issuer (`issuers(issuer) == true`) | `0x7d9Cb2994D86B6a4e65761B5d81DADa69ce54a7f` |
| `globalMaxFeePerGas()` | `20 gwei` (`20000000000` wei) |
| `SponsorRegistry.maxGasPriceOf()` | `20 gwei` ([tx `0x45fe2854...`](https://atlantic.pharosscan.xyz/tx/0x45fe2854fbbeaad2277e373d677807484e268fca96fa8abed92a87961094a29c), block `34577253`) |
| `paused()` | `true` *(intentionally paused until Track 1 vault funding locks >= water level)* |
| `ReferenceApp.run(uint256)` Rule (`0xa444f5e9`) | Active ([tx `0xc47f7545...`](https://atlantic.pharosscan.xyz/tx/0xc47f754544d3aa22df92ec0704f1c26538d3e4c83c63149ee27a13b4b7305476), block `34577236`): `authMode=BUDGET_AND_VOUCHER`, `minDataLen=36`, `maxDataLen=36`, `maxGas=280000`, `ArgCheck[0]: word=0, Op.GTE, a=1` |
| `ReferenceApp.ping()` Rule (`0x5c36b186`) | `[PENDING DEPLOYMENT / LIVE RUN]` *(expected: `minDataLen=4`, `maxDataLen=4`, `maxGas=280000`, `checks=[]`)* |

---

## 2. Initial Account & Quota Snapshots

**Snapshot Block**: `[PENDING DEPLOYMENT / LIVE RUN]`

| Role | Address | Native PROS Balance | `ChallengeSponsor` Remaining Quota | `FirewallSponsor` Remaining Budget | `senderEpoch` | Notes |
|---|---|---|---|---|---|---|
| **Account A** (Experiments / Probes) | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` *(target: `0.02 PROS`)* | `[PENDING]` | `[PENDING]` | Used for firewall & boundary probes |
| **Account B** (Clean Control) | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` *(target: `0.01 PROS`)* | `[PENDING]` | `[PENDING]` | Kept clean for required `CTRL-B` control tx |
| **Account C** (Zero-Quota) | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` *(target: `0 PROS`)* | `[PENDING]` | `[PENDING]` | Zero-budget rejection checks |
| **Deployer / Owner** | `[PENDING LIVE RUN]` | `[PENDING]` | N/A | N/A | N/A | Owns rules, issuers & vault lock/exit |
| **Operator** | `[PENDING LIVE RUN]` | `[PENDING]` | N/A | N/A | N/A | Manages budgets, epochs & pause |
| **Issuer** | `[PENDING LIVE RUN]` | `0 PROS` *(off-chain signer)* | N/A | N/A | N/A | Signs 158-byte EIP-712 vouchers |

### `FirewallSponsor.vaultStatus()` Snapshot

| Field | Value |
|---|---|
| `lockedWei` | `[PENDING DEPLOYMENT / LIVE RUN]` |
| `maxGasPriceWei` | `[PENDING DEPLOYMENT / LIVE RUN]` *(default `20 gwei` -> `~400 PROS` water level; `10 gwei` -> `~200 PROS`)* |
| `pendingExitWei` | `[PENDING DEPLOYMENT / LIVE RUN]` *(expected: `0`)* |
| `exitReadyBlock` | `[PENDING DEPLOYMENT / LIVE RUN]` *(expected: `0`)* |
| `SponsorRegistry.getWithdrawDelayBlocks()` | `[PENDING DEPLOYMENT / LIVE RUN]` |

---

## 3. Required Account B Control Transaction (`CTRL-B`)

Account B is kept clean (no negative probes) and executes a baseline sponsored `0x53` transaction to confirm healthy network sponsorship and clean fee attribution.

| Field | Value |
|---|---|
| **Case ID** | `CTRL-B` |
| **Sender** | Account B (`[PENDING LIVE RUN]`) |
| **Sponsor** | `ChallengeSponsor` (`0xfa219F1493D5ee63cEbC266327E40F0A299D431B`) |
| **Target / Call** | `ReferenceApp` (`0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983`) |
| **Tx Hash** | `[PENDING LIVE RUN]` |
| **Block Number** | `[PENDING LIVE RUN]` |
| **Tx Type / Status** | `0x53` / `[PENDING LIVE RUN]` *(expected: `0x1`)* |
| **Approval Log (`QuotaReserved`)** | `[PENDING LIVE RUN]` *(expected: present)* |
| **Sender Balance Delta (wei)** | `[PENDING LIVE RUN]` *(expected: `0`)* |
| **Fee Bearer** | `[PENDING LIVE RUN]` *(expected: `sponsor`)* |
| **Classification** | `[PENDING LIVE RUN]` *(expected: `APPROVED_SUCCESS`)* |
| **Evidence JSON** | `evidence/CTRL-B.json` *(generated on live run)* |
| **Explorer URL** | `[PENDING LIVE RUN]` |

---

## 4. Side-by-Side Revert Firewall Proof (`BASELINE-B1-run0` vs. `B1-firewall-run0`)

Both transactions send the **exact same guaranteed-reverting calldata**: `ReferenceApp.run(0)` (`0xa444f5e90000000000000000000000000000000000000000000000000000000000000000`) as a Pharos type `0x53` transaction from Account A.

- On **`ChallengeSponsor`** (`BASELINE-B1-run0`), `willPay` lacks calldata argument inspection, approves the transaction, emits `QuotaReserved`, and **burns sponsor gas** when `ReferenceApp.run(0)` reverts (`APPROVED_REVERTED`, sender pays `0`).
- On **`FirewallSponsor`** (`B1-firewall-run0`), `ArgRules` evaluates `word 0 >= 1`, rejects `0` with `Reason.ArgRuleFailed (10)` at `failedArgIndex = 0`, returns `false` (rolling back `willPay` with **no** `Sponsored` log), and **protects the sponsor vault** (`DECLINED`, sponsor pays `0`, sender pays `gasUsed * effectiveGasPrice`).

| Metric | `BASELINE-B1-run0` (`ChallengeSponsor`) | `B1-firewall-run0` (`FirewallSponsor`) |
|---|---|---|
| **Sponsor Contract** | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` | `[PENDING DEPLOYMENT / LIVE RUN]` |
| **Sender** | Account A (`[PENDING LIVE RUN]`) | Account A (`[PENDING LIVE RUN]`) |
| **Target & Calldata** | `ReferenceApp.run(0)` (`0xa444f5e9...0000`) | `ReferenceApp.run(0)` (`0xa444f5e9...0000`) |
| **Pre-Send `checkPayment` Decision** | Approved (no arg check) | `[PENDING LIVE RUN]` *(expected: `ArgRuleFailed` = 10, `failedArgIndex = 0`)* |
| **Tx Hash** | `[PENDING LIVE RUN]` | `[PENDING LIVE RUN]` |
| **Block Number** | `[PENDING LIVE RUN]` | `[PENDING LIVE RUN]` |
| **Receipt Status** | `[PENDING LIVE RUN]` *(expected: `0x0`)* | `[PENDING LIVE RUN]` *(expected: `0x0`)* |
| **Approval Log in Receipt** | `[PENDING LIVE RUN]` *(expected: `QuotaReserved` retained)* | `[PENDING LIVE RUN]` *(expected: `null` — no `Sponsored` log)* |
| **Gas Used** | `[PENDING LIVE RUN]` | `[PENDING LIVE RUN]` |
| **Actual Gas Fee (wei)** | `[PENDING LIVE RUN]` | `[PENDING LIVE RUN]` |
| **Sender Balance Delta (wei)** | `[PENDING LIVE RUN]` *(expected: `0`)* | `[PENDING LIVE RUN]` *(expected: `-actualGasFeeWei`)* |
| **Sponsor Budget Delta (wei)** | `[PENDING LIVE RUN]` *(expected: `-reservedWei`)* | `[PENDING LIVE RUN]` *(expected: `0`)* |
| **Proven Fee Bearer** | `[PENDING LIVE RUN]` *(expected: `sponsor`)* | `[PENDING LIVE RUN]` *(expected: `sender`)* |
| **Classification** | `[PENDING LIVE RUN]` *(expected: `APPROVED_REVERTED`)* | `[PENDING LIVE RUN]` *(expected: `DECLINED`)* |
| **Evidence JSON** | `evidence/BASELINE-B1-run0.json` | `evidence/B1-firewall-run0.json` |
| **Explorer URL** | `[PENDING LIVE RUN]` | `[PENDING LIVE RUN]` |

---

## 5. Full Boundary Evidence Matrix (`A1`, `A1b`, `A2`..`A7`, `B1`..`B3`)

> Populated automatically from `evidence/*.json` via `npm run verify -- --broadcast --write-proof`. See [FEE_ATTRIBUTION.md](FEE_ATTRIBUTION.md) for the complete numeric balance-delta ledger.

| Case ID | Family | Boundary / Policy Scenario | Expected `checkPayment` Reason | Expected Classification & Fee Bearer | Tx Hash | Block | Explorer URL |
|---|---|---|---|---|---|---|---|
| `A1` | A | Valid budget-mode `ReferenceApp.run(n >= 1)` happy path | `Approved` (`0`) | `APPROVED_SUCCESS` / `sponsor` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A1b` | A | Valid voucher-mode (`VOUCHER_ONLY` / session voucher) happy path | `Approved` (`0`) | `APPROVED_SUCCESS` / `sponsor` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A2` | A | Disallowed target or unconfigured selector (`NoRule`) | `NoRule` (`6`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A3` | A | `gasLimit` exceeding `rule.maxGas` (`GasCapExceeded`) | `GasCapExceeded` (`7`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A4` | A | `maxFeePerGas` exceeding rule/global fee cap (`FeeCapExceeded`) | `FeeCapExceeded` (`8`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A5` | A | Missing or malformed 158-byte voucher / invalid issuer signature | `VoucherMissing` (`12`) / `BadSignature` (`18`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A6` | A | Voucher outside nonce window (`NonceOutsideWindow`) or revoked epoch (`VoucherEpochRevoked`) | `NonceOutsideWindow` (`15`) / `VoucherEpochRevoked` (`14`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `A7` | A | Exhausted voucher budget (`VoucherBudgetExhausted`) or exact-call `DataHashMismatch` | `VoucherBudgetExhausted` (`19`) / `DataHashMismatch` (`17`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `B1` | B | Revert firewall side-by-side: `BASELINE-B1-run0` vs `B1-firewall-run0` (`run(0)`) | `ArgRuleFailed` (`10`, `idx=0`) on FirewallSponsor | Baseline: `APPROVED_REVERTED` (`sponsor`) vs Firewall: `DECLINED` (`sender`) | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `B2` | B | Calldata length boundary (`minDataLen` / `maxDataLen` violation) or non-zero `value` | `CalldataLength` (`9`) / `NonZeroValue` (`4`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |
| `B3` | B | Account C zero-budget rejection (`NoBudget`) | `NoBudget` (`11`) | `DECLINED` / `sender` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING LIVE RUN]` |

---

## 6. Reproducibility & Secret-Scan Attestation

Reviewers and operators can independently reproduce all build, test, fork, CLI, and security checks from a clean clone:

```bash
# 1. Install dependencies
npm install

# 2. Build contracts (solc 0.8.24, evm_version = paris, optimizer = 200)
npm run build:contracts

# 3. Run unit, boundary, fuzz & invariant tests against live Pharos Atlantic fork
npm run test:contracts:fork

# 4. Typecheck & test TypeScript CLI, EIP-712 voucher codec, forensics & secret scanner
npm run typecheck
npm run test:cli

# 5. Run live Atlantic preflight & dry-run verification preview
npm run preflight
npm run verify

# 6. Execute live broadcast & regenerate this proof packet + fee ledger
npm run verify -- --broadcast --write-proof

# 7. Verify zero leaked private keys or secrets in the repository
npm run scan:secrets
```

### Verification Attestation Summary

| Check | Command | Status | Notes |
|---|---|---|---|
| Contract compilation (`paris`) | `npm run build:contracts` | `[PENDING LIVE RUN]` | Zero errors |
| Foundry Atlantic fork tests | `npm run test:contracts:fork` | `[PENDING LIVE RUN]` | Includes fuzz & invariant suites |
| TypeScript strict typecheck | `npm run typecheck` | `[PENDING LIVE RUN]` | `strict: true`, `noUncheckedIndexedAccess: true` |
| CLI & forensics unit tests | `npm run test:cli` | `[PENDING LIVE RUN]` | Offline deterministic test suite |
| Live Atlantic verification | `npm run verify -- --broadcast --write-proof` | `[PENDING LIVE RUN]` | Generates `evidence/*.json` |
| Repository secret scan | `npm run scan:secrets` | `[PENDING LIVE RUN]` | Confirms zero private keys committed |

# SUBMISSION_PROOF.md — Pharos Atlantic Track 1 Verification Proof

Generated strictly from verified on-chain `evidence/*.json` records (zero dry-run or synthetic hashes).

## 1. Network & Contract Addresses

| Component | Address / Value |
|---|---|
| Network | Pharos Atlantic Testnet (v0.19.0), Chain ID `688689` |
| Explorer | https://atlantic.pharosscan.xyz |
| `FirewallSponsor` | [`0x774453B7A832c83a1BD4adB4ca1e332107432A8f`](https://atlantic.pharosscan.xyz/address/0x774453B7A832c83a1BD4adB4ca1e332107432A8f) |
| Verified Source (Sourcify `exact_match`) | https://repo.sourcify.dev/688689/0x774453B7A832c83a1BD4adB4ca1e332107432A8f |
| Deploy Tx (Block `34577209`) | [`0xb273f79f...38a031`](https://atlantic.pharosscan.xyz/tx/0xb273f79f1703c4b59a2f26a560ecfc5dcf484570f3fc9dc8680aa731e238a031) |
| Track 1 Vault Lock (`405.0 PROS` @ `20 gwei`, Block `34598856`) | [`0x6434ffe0...6a4e30`](https://atlantic.pharosscan.xyz/tx/0x6434ffe028c15e9eb9ea7669d641934ea7fdf86fa26285999891bd620c6a4e30) |
| `ChallengeSponsor` (Baseline) | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` |
| `ReferenceApp` | `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983` (`run(uint256)` = `0xa444f5e9`, `ping()` = `0x5c36b186`) |
| `SponsorRegistry` | `0x6971878D08a820dCd2ac83a879752788aDE4F6C5` |
| Assigned Cohort (`cohort_133`) | Account A `0xd662fc3fFA695c7B049EBbA4c08aD4A9e25584BC` · Account B (Control) `0x882C01C1a6eA94bbe06d9e1470adEe5971eBA49D` · Account C (Zero Quota) `0x6245f2558c9792450436141426024332c0D5Df80` |
| ERC-165 Live Probes | `supportsInterface(0x01ffc9a7) = true` · `supportsInterface(0x1e0cf379) = true` · `supportsInterface(0xffffffff) = false` |

### Initial & Post-Run Snapshots (`cohort_133`)

| Account / Vault | Address | Before Proof Run | After All 17 Live Txs | Proof Note |
|---|---|---|---|---|
| **Account A** (Experiments) | `0xd662fc3fFA695c7B049EBbA4c08aD4A9e25584BC` | Bal `0.019979 PROS`, Nonce `1`, `CS=0.02`, `FS=0.05` | Bal `0.019502003 PROS`, Nonce `16`, `CS=0.0178`, `FS=0.0412` | Paid exact gas on every declined/direct tx; `0` sender delta on all approved `0x53` txs |
| **Account B** (Clean Control) | `0x882C01C1a6eA94bbe06d9e1470adEe5971eBA49D` | Bal `0.019979 PROS`, Nonce `1`, `CS=0.01`, `FS=0.02` | Bal `0.019979 PROS`, Nonce `2`, `CS=0.01`, `FS=0.0178` | **`0` sender delta** on `CTRL-B`; completely untouched across all 15 subsequent A/C tests & spoofs |
| **Account C** (Zero Quota) | `0x6245f2558c9792450436141426024332c0D5Df80` | Bal `0.019979 PROS`, Nonce `1`, `CS=0.0`, `FS=0.0` | Bal `0.019935261 PROS`, Nonce `2`, `CS=0.0`, `FS=0.0` | Declined (`NoBudget`); paid exact `-43739000000000 wei` gas |
| **`FirewallSponsor` Vault** | `0x774453B7A832c83a1BD4adB4ca1e332107432A8f` | Locked `405.000000000 PROS` (`20 gwei` cap) | Locked `404.999652644 PROS` (`-0.000347356 PROS`) | Exact wei match to sum of 4 approved `0x53` txs: `86,826 + 86,830 + 86,850 + 86,850 = 347,356 gas @ 1 gwei` |

## 2. Side-by-Side Revert Firewall Proof (`ReferenceApp.run(0)`)

| Metric | Baseline (`ChallengeSponsor`) | `FirewallSponsor` |
|---|---|---|
| Case | `BASELINE-B1-run0` | `B1-firewall-run0` |
| Pre-send `checkPayment` | `Approved` | `ArgRuleFailed(arg=0)` |
| Tx Status | `0x0` | `0x0` |
| Sponsor Approval Log | `QuotaReserved` | `none` |
| Sender Balance Delta (PROS) | `0` | `-0.000040895` |
| Sponsor Budget Delta (PROS) | `-0.0022` | `0` |
| Verified Fee Bearer | **sponsor** | **sender** |
| Classification | `APPROVED_REVERTED` | `DECLINED` |
| Explorer Link | [0xccda4ad6...558a5d](https://atlantic.pharosscan.xyz/tx/0xccda4ad6cbe53e8d782b39293aac1975e26bbdc80f59ff0b169f540039558a5d) | [0x7ee66e08...27d3f0](https://atlantic.pharosscan.xyz/tx/0x7ee66e082b145a47bab9e81c067d934e022cd9fd592571223fcb47b15a27d3f0) |

## 3. Complete Boundary Verification Matrix

| Case | Family | Sponsor | Type | Status | Pre-Send Decision | Sponsor Log | Sender Delta (PROS) | Budget Delta (PROS) | Fee Bearer | Classification | Tx |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `BASELINE-B1-run0` | BASELINE | `0xfa21...431B` | `0x53` | `0x0` | `Approved` | `QuotaReserved` | `0` | `-0.0022` | **sponsor** | `APPROVED_REVERTED` | [0xccda4ad6...558a5d](https://atlantic.pharosscan.xyz/tx/0xccda4ad6cbe53e8d782b39293aac1975e26bbdc80f59ff0b169f540039558a5d) |
| `CTRL-B` | CTRL | `0x7744...2A8f` | `0x53` | `0x1` | `Approved` | `Sponsored` | `0` | `-0.0022` | **sponsor** | `APPROVED_SUCCESS` | [0x5720284f...f038cf](https://atlantic.pharosscan.xyz/tx/0x5720284f7005f252b949d63314b429ed686b1c0100b75d1b99056685c8f038cf) |
| `A1-spoof-C` | A | `0x7744...2A8f` | `0x53` | `0x0` | `NoBudget` | `none` | `-0.000043739` | `0` | **sender** | `DECLINED` | [0x32000d0c...7b0be6](https://atlantic.pharosscan.xyz/tx/0x32000d0c9f6c16fa76969a07f3cf981e3d2a085c7bf606a7ca244d55a27b0be6) |
| `A1b-wrong-sender-voucher` | A | `0x7744...2A8f` | `0x53` | `0x0` | `BadSignature` | `none` | `-0.000057762` | `0` | **sender** | `DECLINED` | [0x9e953aa6...4a20c9](https://atlantic.pharosscan.xyz/tx/0x9e953aa6aa7e874cb4680306db356b980e5564675e24e7f450f08f8a2c4a20c9) |
| `A2-selector-tamper` | A | `0x7744...2A8f` | `0x53` | `0x0` | `NoRule` | `none` | `-0.000029597` | `0` | **sender** | `DECLINED` | [0xc5610b22...193170](https://atlantic.pharosscan.xyz/tx/0xc5610b22032d928ccb39cea5dfea379dd6a89b1f9384c88a8873ce5e72193170) |
| `A3-target-tamper` | A | `0x7744...2A8f` | `0x53` | `0x0` | `NoRule` | `none` | `-0.000029737` | `0` | **sender** | `DECLINED` | [0x3c68dc84...0ae374](https://atlantic.pharosscan.xyz/tx/0x3c68dc8467951cc7f4f0e07a329f44fda60bade484cb158eee78c577660ae374) |
| `A4-nonzero-value` | A | `0x7744...2A8f` | `0x53` | `0x0` | `NonZeroValue` | `none` | `-0.000026479` | `0` | **sender** | `DECLINED` | [0xd2e3638a...433a11](https://atlantic.pharosscan.xyz/tx/0xd2e3638a79ec5d73fe42d492a10aa5cecf1a8358f187db06e00c001b35433a11) |
| `A5-gas-cap-exceeded` | A | `0x7744...2A8f` | `0x53` | `0x0` | `GasCapExceeded` | `none` | `-0.000030277` | `0` | **sender** | `DECLINED` | [0x443424e5...59b9b2](https://atlantic.pharosscan.xyz/tx/0x443424e5909fe2d56d3651d0685d5106268db3cb37c94a4540fadfb82359b9b2) |
| `A6-nonce-outside-window` | A | `0x7744...2A8f` | `0x53` | `0x0` | `NonceOutsideWindow` | `none` | `-0.000049684` | `0` | **sender** | `DECLINED` | [0xab3f0961...3b661e](https://atlantic.pharosscan.xyz/tx/0xab3f0961a04f108d304640d84beb475a6acfe0e4cee4dbc3f5ff8ab8953b661e) |
| `A7-epoch-revoked` | A | `0x7744...2A8f` | `0x53` | `0x0` | `VoucherEpochRevoked` | `none` | `-0.000049358` | `0` | **sender** | `DECLINED` | [0x91e352e1...64a8d1](https://atlantic.pharosscan.xyz/tx/0x91e352e1a85a40dcc97fdef3cea046298d8af74cbfc32a757ea0477d2464a8d1) |
| `B1-firewall-run0` | B | `0x7744...2A8f` | `0x53` | `0x0` | `ArgRuleFailed[0]` | `none` | `-0.000040895` | `0` | **sender** | `DECLINED` | [0x7ee66e08...27d3f0](https://atlantic.pharosscan.xyz/tx/0x7ee66e082b145a47bab9e81c067d934e022cd9fd592571223fcb47b15a27d3f0) |
| `B2-approved-run7` | B | `0x7744...2A8f` | `0x53` | `0x1` | `Approved` | `Sponsored` | `0` | `-0.0022` | **sponsor** | `APPROVED_SUCCESS` | [0xf606381c...35c947](https://atlantic.pharosscan.xyz/tx/0xf606381c55a36f7538c333ee33aa4ae84db94a34c02551c6f84375626135c947) |
| `B3-1-approved-0x53` | B | `0x7744...2A8f` | `0x53` | `0x1` | `Approved` | `Sponsored` | `0` | `-0.0022` | **sponsor** | `APPROVED_SUCCESS` | [0x62465163...c69a19](https://atlantic.pharosscan.xyz/tx/0x624651637d50fa01a9603a091d5e2c8f4b06eb6513125a047b0b1bd132c69a19) |
| `B3-2-direct-willpay-self` | B | `0x7744...2A8f` | `0x02` | `0x1` | `DirectWillPayReturnedTrue` | `Sponsored` | `-0.000089461` | `-0.0022` | **sender** | `SELF_PAID_STANDARD_TX` | [0x69e8746c...7426bb](https://atlantic.pharosscan.xyz/tx/0x69e8746c24a49f557d35a22869ab5ca5db1acb6b56cfdc2cd250a55f507426bb) |
| `B3-3-direct-willpay-spoof` | B | `0x7744...2A8f` | `0x02` | `0x1` | `DirectWillPayReturnedFalse` | `none` | `-0.00003284` | `0` | **sender** | `SELF_PAID_STANDARD_TX` | [0xf4388060...0c9918](https://atlantic.pharosscan.xyz/tx/0xf4388060e28d1e076c8d79036b676113ee8fc17a3b1188b2d2e24bee4e0c9918) |
| `B3-4-declined-run0` | B | `0x7744...2A8f` | `0x53` | `0x0` | `ArgRuleFailed[0]` | `none` | `-0.000040907` | `0` | **sender** | `DECLINED` | [0xe47aa05e...187487](https://atlantic.pharosscan.xyz/tx/0xe47aa05ec12aef1748f0f0cd02b586d7f35f9c3e1201860ab41cf824e3187487) |
| `B3-5-approved-run7` | B | `0x7744...2A8f` | `0x53` | `0x1` | `Approved` | `Sponsored` | `0` | `-0.0022` | **sponsor** | `APPROVED_SUCCESS` | [0xebdaf38a...126cc1](https://atlantic.pharosscan.xyz/tx/0xebdaf38aaedbb13d1d460e1f24f38ca3c4c13109c352ee2a3c1e422b5c126cc1) |

## 4. Independent Reproducibility & Verification Commands

```bash
npm install
npm run build:contracts         # solc 0.8.24, evm_version = paris, 0 warnings
npm run test:contracts:fork     # 37/37 Foundry tests pass against live Atlantic fork (0 mocks)
npm run typecheck               # 0 TypeScript errors
npm run test:cli                # 24/24 CLI, 0x53 RLP, voucher & forensics tests pass
npm run scan:secrets            # PASS (0 leaked keys, .env gitignored)
```

- Detailed wei-level balance-delta & log forensics: [FEE_ATTRIBUTION.md](FEE_ATTRIBUTION.md)
- Raw per-case JSON receipts & block-pinned snapshots: `evidence/*.json`
- Deployment & configuration manifest: [deployments/firewall-sponsor-688689.json](deployments/firewall-sponsor-688689.json)

# FEE_ATTRIBUTION.md — Cryptographic & Balance-Delta Fee Attribution Audit

## 1. Attribution Methodology (Pharos Atlantic v0.19.0)

On Pharos Atlantic, a declined type `0x53` transaction receipt may still include the sponsor address in the receipt `payer` metadata field, and shared sponsor vault balances can fluctuate across concurrent transactions. Therefore, fee attribution in this audit **never trusts `receipt.payer` or shared vault balance alone**. Every transaction is classified strictly from:

1. **Transaction type**: standard (`0x00`/`0x01`/`0x02`) transactions are always `SELF_PAID_STANDARD_TX` (`feeBearer = sender`).
2. **Receipt status** (`0x1` vs `0x0`).
3. **Block-boundary sender balance delta**: `bal(block) - bal(block - 1)` compared against `actualGasFeeWei = gasUsed * effectiveGasPrice`.
4. **Topic0-decoded sponsor approval logs** (`FirewallSponsor.Sponsored` or `ChallengeSponsor.QuotaReserved`), which persist on-chain **only** when `willPay` returned `true` (rolling back completely on `false`, revert, or OOG).

- Network: Pharos Atlantic Testnet (Chain ID `688689`)
- Audited Transactions: 17

## 2. Per-Transaction Fee Attribution Table

| Case | Block | Type | Status | Gas Used | Eff. Gas Price (gwei) | Actual Fee (wei) | Sender Delta (wei) | Delta Proof | Sponsor Log | Fee Bearer | Classification | Tx |
|---|---|---|---|---:|---:|---:|---:|---|---|---|---|---|
| `BASELINE-B1-run0` | 34669061 | `0x53` | `0x0` | 34233 | 1 | 34233000000000 | 0 | delta == 0 (sponsor paid) | `QuotaReserved` | **sponsor** | `APPROVED_REVERTED` | [0xccda4ad6...558a5d](https://atlantic.pharosscan.xyz/tx/0xccda4ad6cbe53e8d782b39293aac1975e26bbdc80f59ff0b169f540039558a5d) |
| `CTRL-B` | 34669050 | `0x53` | `0x1` | 86826 | 1 | 86826000000000 | 0 | delta == 0 (sponsor paid) | `Sponsored` | **sponsor** | `APPROVED_SUCCESS` | [0x5720284f...f038cf](https://atlantic.pharosscan.xyz/tx/0x5720284f7005f252b949d63314b429ed686b1c0100b75d1b99056685c8f038cf) |
| `A1-spoof-C` | 34669275 | `0x53` | `0x0` | 43739 | 1 | 43739000000000 | -43739000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x32000d0c...7b0be6](https://atlantic.pharosscan.xyz/tx/0x32000d0c9f6c16fa76969a07f3cf981e3d2a085c7bf606a7ca244d55a27b0be6) |
| `A1b-wrong-sender-voucher` | 34669290 | `0x53` | `0x0` | 57762 | 1 | 57762000000000 | -57762000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x9e953aa6...4a20c9](https://atlantic.pharosscan.xyz/tx/0x9e953aa6aa7e874cb4680306db356b980e5564675e24e7f450f08f8a2c4a20c9) |
| `A2-selector-tamper` | 34669308 | `0x53` | `0x0` | 29597 | 1 | 29597000000000 | -29597000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0xc5610b22...193170](https://atlantic.pharosscan.xyz/tx/0xc5610b22032d928ccb39cea5dfea379dd6a89b1f9384c88a8873ce5e72193170) |
| `A3-target-tamper` | 34669322 | `0x53` | `0x0` | 29737 | 1 | 29737000000000 | -29737000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x3c68dc84...0ae374](https://atlantic.pharosscan.xyz/tx/0x3c68dc8467951cc7f4f0e07a329f44fda60bade484cb158eee78c577660ae374) |
| `A4-nonzero-value` | 34669338 | `0x53` | `0x0` | 26479 | 1 | 26479000000000 | -26479000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0xd2e3638a...433a11](https://atlantic.pharosscan.xyz/tx/0xd2e3638a79ec5d73fe42d492a10aa5cecf1a8358f187db06e00c001b35433a11) |
| `A5-gas-cap-exceeded` | 34669355 | `0x53` | `0x0` | 30277 | 1 | 30277000000000 | -30277000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x443424e5...59b9b2](https://atlantic.pharosscan.xyz/tx/0x443424e5909fe2d56d3651d0685d5106268db3cb37c94a4540fadfb82359b9b2) |
| `A6-nonce-outside-window` | 34669370 | `0x53` | `0x0` | 49684 | 1 | 49684000000000 | -49684000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0xab3f0961...3b661e](https://atlantic.pharosscan.xyz/tx/0xab3f0961a04f108d304640d84beb475a6acfe0e4cee4dbc3f5ff8ab8953b661e) |
| `A7-epoch-revoked` | 34669395 | `0x53` | `0x0` | 49358 | 1 | 49358000000000 | -49358000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x91e352e1...64a8d1](https://atlantic.pharosscan.xyz/tx/0x91e352e1a85a40dcc97fdef3cea046298d8af74cbfc32a757ea0477d2464a8d1) |
| `B1-firewall-run0` | 34669076 | `0x53` | `0x0` | 40895 | 1 | 40895000000000 | -40895000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0x7ee66e08...27d3f0](https://atlantic.pharosscan.xyz/tx/0x7ee66e082b145a47bab9e81c067d934e022cd9fd592571223fcb47b15a27d3f0) |
| `B2-approved-run7` | 34669412 | `0x53` | `0x1` | 86830 | 1 | 86830000000000 | 0 | delta == 0 (sponsor paid) | `Sponsored` | **sponsor** | `APPROVED_SUCCESS` | [0xf606381c...35c947](https://atlantic.pharosscan.xyz/tx/0xf606381c55a36f7538c333ee33aa4ae84db94a34c02551c6f84375626135c947) |
| `B3-1-approved-0x53` | 34669427 | `0x53` | `0x1` | 86850 | 1 | 86850000000000 | 0 | delta == 0 (sponsor paid) | `Sponsored` | **sponsor** | `APPROVED_SUCCESS` | [0x62465163...c69a19](https://atlantic.pharosscan.xyz/tx/0x624651637d50fa01a9603a091d5e2c8f4b06eb6513125a047b0b1bd132c69a19) |
| `B3-2-direct-willpay-self` | 34669434 | `0x02` | `0x1` | 89461 | 1 | 89461000000000 | -89461000000000 | delta == -actualFee (sender paid) | `Sponsored` | **sender** | `SELF_PAID_STANDARD_TX` | [0x69e8746c...7426bb](https://atlantic.pharosscan.xyz/tx/0x69e8746c24a49f557d35a22869ab5ca5db1acb6b56cfdc2cd250a55f507426bb) |
| `B3-3-direct-willpay-spoof` | 34669442 | `0x02` | `0x1` | 32840 | 1 | 32840000000000 | -32840000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `SELF_PAID_STANDARD_TX` | [0xf4388060...0c9918](https://atlantic.pharosscan.xyz/tx/0xf4388060e28d1e076c8d79036b676113ee8fc17a3b1188b2d2e24bee4e0c9918) |
| `B3-4-declined-run0` | 34669451 | `0x53` | `0x0` | 40907 | 1 | 40907000000000 | -40907000000000 | delta == -actualFee (sender paid) | `none` | **sender** | `DECLINED` | [0xe47aa05e...187487](https://atlantic.pharosscan.xyz/tx/0xe47aa05ec12aef1748f0f0cd02b586d7f35f9c3e1201860ab41cf824e3187487) |
| `B3-5-approved-run7` | 34669459 | `0x53` | `0x1` | 86850 | 1 | 86850000000000 | 0 | delta == 0 (sponsor paid) | `Sponsored` | **sponsor** | `APPROVED_SUCCESS` | [0xebdaf38a...126cc1](https://atlantic.pharosscan.xyz/tx/0xebdaf38aaedbb13d1d460e1f24f38ca3c4c13109c352ee2a3c1e422b5c126cc1) |

## 3. Clean Control Account B Summary

- `CTRL-B` verified on-chain: tx [0x5720284f...f038cf](https://atlantic.pharosscan.xyz/tx/0x5720284f7005f252b949d63314b429ed686b1c0100b75d1b99056685c8f038cf), block `34669050`, `classification=APPROVED_SUCCESS`, `feeBearer=sponsor`, `senderDelta=0 wei`.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AbiCoder, getAddress, id as keccak256Id, keccak256, solidityPacked } from 'ethers';

import {
  QUOTA_RESERVED_TOPIC0,
  SPONSORED_TOPIC0,
  SPONSOR_LOG_INTERFACE,
  buildEvidenceRecord,
  classifyReceipt,
  decodeSponsorLogs,
  type RawReceiptLog,
} from '../src/forensics.js';
import { scanWorkspace } from '../src/secret-scan.js';

const CHALLENGE_SPONSOR = getAddress('0xfa219F1493D5ee63cEbC266327E40F0A299D431B');
const REFERENCE_APP = getAddress('0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983');
const SAMPLE_FIREWALL_SPONSOR = getAddress('0x1111111111111111111111111111111111111111');
const SENDER_A = getAddress('0x2222222222222222222222222222222222222222');
const SENDER_B = getAddress('0x3333333333333333333333333333333333333333');
const SENDER_C = getAddress('0x4444444444444444444444444444444444444444');

const RUN_SELECTOR = '0xa444f5e9';
const RULE_KEY_RUN = keccak256(
  solidityPacked(['address', 'bytes4'], [REFERENCE_APP, RUN_SELECTOR]),
);
const SAMPLE_VOUCHER_ID = keccak256(
  AbiCoder.defaultAbiCoder().encode(['string', 'uint256'], ['voucher-unit-test', 1n]),
);

function encodeSponsoredLog(params: {
  sponsor?: string;
  sender: string;
  nonce: bigint;
  ruleKey: string;
  reserveWei: bigint;
  voucherId: string;
  logIndex?: number;
}): RawReceiptLog {
  const fragment = SPONSOR_LOG_INTERFACE.getEvent('Sponsored');
  assert.ok(fragment, 'Sponsored event fragment must exist');
  const encoded = SPONSOR_LOG_INTERFACE.encodeEventLog(fragment, [
    params.sender,
    params.nonce,
    params.ruleKey,
    params.reserveWei,
    params.voucherId,
  ]);
  return {
    address: params.sponsor ?? SAMPLE_FIREWALL_SPONSOR,
    topics: encoded.topics,
    data: encoded.data,
    logIndex: params.logIndex ?? 0,
  };
}

function encodeQuotaReservedLog(params: {
  sponsor?: string;
  sender: string;
  nonce: bigint;
  reservedWei: bigint;
  remainingWei: bigint;
  logIndex?: number;
}): RawReceiptLog {
  const fragment = SPONSOR_LOG_INTERFACE.getEvent('QuotaReserved');
  assert.ok(fragment, 'QuotaReserved event fragment must exist');
  const encoded = SPONSOR_LOG_INTERFACE.encodeEventLog(fragment, [
    params.sender,
    params.nonce,
    params.reservedWei,
    params.remainingWei,
  ]);
  return {
    address: params.sponsor ?? CHALLENGE_SPONSOR,
    topics: encoded.topics,
    data: encoded.data,
    logIndex: params.logIndex ?? 0,
  };
}

describe('decodeSponsorLogs', () => {
  it('computes exact canonical topic0 hashes for Sponsored and QuotaReserved', () => {
    assert.equal(
      SPONSORED_TOPIC0,
      keccak256Id('Sponsored(address,uint64,bytes32,uint256,bytes32)'),
    );
    assert.equal(
      QUOTA_RESERVED_TOPIC0,
      keccak256Id('QuotaReserved(address,uint64,uint256,uint256)'),
    );
  });

  it('round-trips FirewallSponsor.Sponsored log cleanly', () => {
    const reserveWei = 220_000n * 10_000_000_000n;
    const rawLog = encodeSponsoredLog({
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_A,
      nonce: 42n,
      ruleKey: RULE_KEY_RUN,
      reserveWei,
      voucherId: SAMPLE_VOUCHER_ID,
      logIndex: 3,
    });

    const decoded = decodeSponsorLogs([rawLog], SAMPLE_FIREWALL_SPONSOR);
    assert.equal(decoded.length, 1);
    const entry = decoded[0];
    assert.ok(entry);
    assert.equal(entry.kind, 'Sponsored');
    assert.equal(entry.address, SAMPLE_FIREWALL_SPONSOR);
    assert.equal(entry.topic0, SPONSORED_TOPIC0);
    assert.equal(entry.logIndex, 3);
    assert.equal(entry.sender, SENDER_A);
    assert.equal(entry.nonce, '42');
    assert.equal(entry.ruleKey, RULE_KEY_RUN);
    assert.equal(entry.reserveWei, reserveWei.toString());
    assert.equal(entry.voucherId, SAMPLE_VOUCHER_ID);
  });

  it('round-trips ChallengeSponsor.QuotaReserved log cleanly', () => {
    const reservedWei = 220_000n * 1_000_000_000n;
    const remainingWei = 19_780_000_000_000_000n;
    const rawLog = encodeQuotaReservedLog({
      sponsor: CHALLENGE_SPONSOR,
      sender: SENDER_A,
      nonce: 7n,
      reservedWei,
      remainingWei,
      logIndex: 1,
    });

    const decoded = decodeSponsorLogs([rawLog], CHALLENGE_SPONSOR);
    assert.equal(decoded.length, 1);
    const entry = decoded[0];
    assert.ok(entry);
    assert.equal(entry.kind, 'QuotaReserved');
    assert.equal(entry.address, CHALLENGE_SPONSOR);
    assert.equal(entry.topic0, QUOTA_RESERVED_TOPIC0);
    assert.equal(entry.logIndex, 1);
    assert.equal(entry.sender, SENDER_A);
    assert.equal(entry.nonce, '7');
    assert.equal(entry.reservedWei, reservedWei.toString());
    assert.equal(entry.remainingWei, remainingWei.toString());
  });

  it('filters by sponsor address and ignores unrelated or malformed logs', () => {
    const sponsored = encodeSponsoredLog({
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_B,
      nonce: 1n,
      ruleKey: RULE_KEY_RUN,
      reserveWei: 1_000_000n,
      voucherId: SAMPLE_VOUCHER_ID,
    });
    const unrelatedLog: RawReceiptLog = {
      address: REFERENCE_APP,
      topics: [keccak256Id('Ran(address,uint256)')],
      data: '0x',
    };
    const malformedLog: RawReceiptLog = {
      address: SAMPLE_FIREWALL_SPONSOR,
      topics: [SPONSORED_TOPIC0], // missing indexed topics
      data: '0x1234',
    };

    const filteredWrongSponsor = decodeSponsorLogs(
      [sponsored, unrelatedLog, malformedLog],
      CHALLENGE_SPONSOR,
    );
    assert.equal(filteredWrongSponsor.length, 0);

    const filteredRightSponsor = decodeSponsorLogs(
      [sponsored, unrelatedLog, malformedLog],
      SAMPLE_FIREWALL_SPONSOR,
    );
    assert.equal(filteredRightSponsor.length, 1);
    assert.equal(filteredRightSponsor[0]?.kind, 'Sponsored');
  });
});

describe('classifyReceipt (Pharos Atlantic 0x53 fee attribution)', () => {
  it('classifies declined 0x53 tx as DECLINED with feeBearer=sender even when receipt names payer', () => {
    // Observed Atlantic parameters: gasUsed=34942, effectiveGasPrice=1 gwei, senderDelta=-34942 gwei
    const gasUsed = 34_942n;
    const effectiveGasPrice = 1_000_000_000n;
    const actualFee = gasUsed * effectiveGasPrice; // 34_942_000_000_000n
    const balanceBefore = 20_000_000_000_000_000n;
    const balanceAfter = balanceBefore - actualFee;

    const result = classifyReceipt({
      txType: '0x53',
      status: '0x0',
      gasUsed,
      effectiveGasPrice,
      senderBalanceBeforeWei: balanceBefore,
      senderBalanceAfterWei: balanceAfter,
      logs: [],
      sponsorAddress: CHALLENGE_SPONSOR,
      receiptPayer: CHALLENGE_SPONSOR,
    });

    assert.equal(result.classification, 'DECLINED');
    assert.equal(result.feeBearer, 'sender');
    assert.equal(result.isSponsoredType53, true);
    assert.equal(result.statusHex, '0x0');
    assert.equal(result.actualGasFeeWei, 34_942_000_000_000n);
    assert.equal(result.senderDeltaWei, -34_942_000_000_000n);
    assert.equal(result.sponsoredLog, null);
    assert.equal(result.receiptPayerIgnored, CHALLENGE_SPONSOR);
    assert.ok(
      result.warnings.some((w) => w.includes('ignored')),
      'must note that receipt.payer metadata was ignored',
    );
  });

  it('classifies approved-then-reverted 0x53 tx (ChallengeSponsor QuotaReserved) as APPROVED_REVERTED with feeBearer=sponsor', () => {
    // Observed Atlantic parameters: gasUsed=34233, effectiveGasPrice=1 gwei, QuotaReserved persisted, senderDelta=0
    const gasUsed = 34_233n;
    const effectiveGasPrice = 1_000_000_000n;
    const balanceBefore = 20_000_000_000_000_000n;
    const quotaLog = encodeQuotaReservedLog({
      sponsor: CHALLENGE_SPONSOR,
      sender: SENDER_A,
      nonce: 10n,
      reservedWei: 220_000n * effectiveGasPrice,
      remainingWei: 19_780_000_000_000_000n,
    });

    const result = classifyReceipt({
      txType: '0x53',
      status: '0x0',
      gasUsed,
      effectiveGasPrice,
      senderBalanceBeforeWei: balanceBefore,
      senderBalanceAfterWei: balanceBefore,
      logs: [quotaLog],
      sponsorAddress: CHALLENGE_SPONSOR,
      receiptPayer: CHALLENGE_SPONSOR,
    });

    assert.equal(result.classification, 'APPROVED_REVERTED');
    assert.equal(result.feeBearer, 'sponsor');
    assert.equal(result.statusHex, '0x0');
    assert.equal(result.actualGasFeeWei, 34_233_000_000_000n);
    assert.equal(result.senderDeltaWei, 0n);
    assert.ok(result.sponsoredLog);
    assert.equal(result.sponsoredLog.kind, 'QuotaReserved');
  });

  it('classifies approved-then-reverted 0x53 tx (FirewallSponsor Sponsored) as APPROVED_REVERTED with feeBearer=sponsor', () => {
    const gasUsed = 58_100n;
    const effectiveGasPrice = 10_000_000_000n;
    const balanceBefore = 50_000_000_000_000_000n;
    const sponsoredLog = encodeSponsoredLog({
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_A,
      nonce: 11n,
      ruleKey: RULE_KEY_RUN,
      reserveWei: 220_000n * effectiveGasPrice,
      voucherId: SAMPLE_VOUCHER_ID,
    });

    const result = classifyReceipt({
      txType: 0x53,
      status: 0,
      gasUsed,
      effectiveGasPrice,
      senderBalanceBeforeWei: balanceBefore,
      senderBalanceAfterWei: balanceBefore,
      logs: [sponsoredLog],
      sponsorAddress: SAMPLE_FIREWALL_SPONSOR,
    });

    assert.equal(result.classification, 'APPROVED_REVERTED');
    assert.equal(result.feeBearer, 'sponsor');
    assert.equal(result.sponsoredLog?.kind, 'Sponsored');
    assert.equal(result.senderDeltaWei, 0n);
  });

  it('classifies approved-success 0x53 tx as APPROVED_SUCCESS with feeBearer=sponsor', () => {
    const gasUsed = 64_500n;
    const effectiveGasPrice = 10_000_000_000n;
    const balanceBefore = 25_000_000_000_000_000n;
    const sponsoredLog = encodeSponsoredLog({
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_B,
      nonce: 3n,
      ruleKey: RULE_KEY_RUN,
      reserveWei: 220_000n * effectiveGasPrice,
      voucherId: SAMPLE_VOUCHER_ID,
    });

    const result = classifyReceipt({
      txType: '0x53',
      status: '0x1',
      gasUsed,
      effectiveGasPrice,
      senderBalanceBeforeWei: balanceBefore,
      senderBalanceAfterWei: balanceBefore,
      logs: [sponsoredLog],
      sponsorAddress: SAMPLE_FIREWALL_SPONSOR,
    });

    assert.equal(result.classification, 'APPROVED_SUCCESS');
    assert.equal(result.feeBearer, 'sponsor');
    assert.equal(result.statusHex, '0x1');
    assert.equal(result.senderDeltaWei, 0n);
    assert.equal(result.actualGasFeeWei, 645_000_000_000_000n);
    assert.equal(result.sponsoredLog?.kind, 'Sponsored');
  });

  it('classifies standard type 0x02 tx as SELF_PAID_STANDARD_TX with feeBearer=sender even if willPay emitted Sponsored', () => {
    const gasUsed = 48_000n;
    const effectiveGasPrice = 10_000_000_000n;
    const actualFee = gasUsed * effectiveGasPrice;
    const balanceBefore = 30_000_000_000_000_000n;
    const balanceAfter = balanceBefore - actualFee;

    // Boundary B3: direct standard tx calling FirewallSponsor.willPay(ctx) with ctx.sender == msg.sender
    const directWillPayLog = encodeSponsoredLog({
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_A,
      nonce: 12n,
      ruleKey: RULE_KEY_RUN,
      reserveWei: 220_000n * effectiveGasPrice,
      voucherId: SAMPLE_VOUCHER_ID,
    });

    const result = classifyReceipt({
      txType: '0x02',
      status: '0x1',
      gasUsed,
      effectiveGasPrice,
      senderBalanceBeforeWei: balanceBefore,
      senderBalanceAfterWei: balanceAfter,
      logs: [directWillPayLog],
      sponsorAddress: SAMPLE_FIREWALL_SPONSOR,
    });

    assert.equal(result.classification, 'SELF_PAID_STANDARD_TX');
    assert.equal(result.feeBearer, 'sender');
    assert.equal(result.isSponsoredType53, false);
    assert.equal(result.txTypeHex, '0x02');
    assert.equal(result.senderDeltaWei, -actualFee);
  });

  it('classifies pre-inclusion rejection and receipt timeout accurately', () => {
    const rejected = classifyReceipt({
      txType: '0x53',
      status: null,
      gasUsed: 0n,
      effectiveGasPrice: 0n,
      senderBalanceBeforeWei: 1_000n,
      senderBalanceAfterWei: 1_000n,
      preInclusionError: 'insufficient funds for gas * price + value',
    });
    assert.equal(rejected.classification, 'REJECTED_BEFORE_INCLUSION');
    assert.equal(rejected.feeBearer, 'unknown');

    const timedOut = classifyReceipt({
      txType: '0x53',
      status: null,
      gasUsed: 0n,
      effectiveGasPrice: 0n,
      senderBalanceBeforeWei: 1_000n,
      senderBalanceAfterWei: 1_000n,
      timedOut: true,
    });
    assert.equal(timedOut.classification, 'INCONCLUSIVE_TIMEOUT');
    assert.equal(timedOut.feeBearer, 'unknown');
  });
});

describe('buildEvidenceRecord (SPEC_FREEZE.md Section 6)', () => {
  it('constructs a compliant DRY_RUN_PREVIEW evidence record with exact delta computation', () => {
    const record = buildEvidenceRecord({
      caseName: 'B1-firewall-run0',
      family: 'B',
      sponsor: SAMPLE_FIREWALL_SPONSOR,
      sender: SENDER_C,
      txHash: null,
      blockNumber: null,
      txType: '0x53',
      status: null,
      gasLimit: 220_000n,
      gasUsed: null,
      effectiveGasPrice: null,
      actualGasFeeWei: null,
      decision: {
        reason: 'ArgRuleFailed',
        reasonCode: 10,
        failedArgIndex: 0,
        source: 'checkPayment at pre-send block',
      },
      senderBalanceBeforeWei: 10_000_000_000_000_000n,
      senderBalanceAfterWei: 10_000_000_000_000_000n,
      senderBalanceBlocks: [12345, 12345],
      sponsorBudgetAccount: SENDER_C,
      sponsorBudgetBeforeWei: 20_000_000_000_000_000n,
      sponsorBudgetAfterWei: 20_000_000_000_000_000n,
      sponsorBudgetBlocks: [12345, 12345],
      sponsoredLog: null,
      feeBearer: 'unknown',
      classification: 'DRY_RUN_PREVIEW',
    });

    assert.equal(record.case, 'B1-firewall-run0');
    assert.equal(record.family, 'B');
    assert.equal(record.txHash, null);
    assert.equal(record.explorer, null);
    assert.equal(record.type, '0x53');
    assert.equal(record.decision.reason, 'ArgRuleFailed');
    assert.equal(record.decision.reasonCode, 10);
    assert.equal(record.decision.failedArgIndex, 0);
    assert.equal(record.senderBalance.delta, '0');
    assert.deepEqual(record.senderBalance.blocks, [12345, 12345]);
    assert.equal(record.sponsorBudget.account, SENDER_C);
    assert.equal(record.classification, 'DRY_RUN_PREVIEW');
  });
});

describe('secret-scan', () => {
  it('passes on a clean temporary workspace with .env ignored and flags leaked keys', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'firewall-sponsor-scan-'));
    try {
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), '.env\n*.key\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, '.env.example'), 'PRIVATE_KEY_A=\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, 'clean.ts'), 'export const x = 42;\n', 'utf8');

      const cleanResult = scanWorkspace(tmpDir);
      assert.equal(cleanResult.ok, true);
      assert.equal(cleanResult.envIgnored, true);
      assert.equal(cleanResult.findings.length, 0);

      // Dynamically construct a synthetic 64-hex string so this test file itself stays clean
      const syntheticHex = `0x${'ab'.repeat(32)}`;
      fs.writeFileSync(
        path.join(tmpDir, 'leak.ts'),
        `const privateKey = "${syntheticHex}";\n`,
        'utf8',
      );

      const leakResult = scanWorkspace(tmpDir);
      assert.equal(leakResult.ok, false);
      assert.ok(
        leakResult.findings.some((f) => f.rule === 'HARDCODED_PRIVATE_KEY'),
        'scanner must detect hardcoded private key',
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

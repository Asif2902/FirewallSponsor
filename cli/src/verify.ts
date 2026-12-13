// SPDX-License-Identifier: Apache-2.0
// Pharos Atlantic Track 1 (Chain ID 688689) Boundary Verification & Proof Generator CLI.
// ALWAYS runs in DRY-RUN mode unless `--broadcast` is explicitly passed.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Interface,
  Wallet,
  ZeroHash,
  formatEther,
  formatUnits,
  getAddress,
  parseUnits,
} from 'ethers';

import {
  CHALLENGE_SPONSOR_ABI,
  FIREWALL_SPONSOR_ABI,
  PROJECT_ROOT,
  REASON_NAMES,
  REFERENCE_APP_ABI,
  createAtlanticRpc,
  loadConfig,
  redactError,
  redactSecrets,
  tryLoadWalletFromEnv,
  type AtlanticConfig,
  type AtlanticRpc,
} from './config.js';
import {
  WILLPAY_SELECTOR,
  decodeSponsoredTransaction,
  signSponsoredTransaction,
} from './tx53.js';
import {
  computeVoucherDigest,
  decodePackedVoucher,
  signVoucher,
  type SignedVoucher,
} from './voucher.js';
import { runPreflight, type PreflightResult } from './preflight.js';
import {
  buildEvidenceRecord,
  captureSnapshot,
  inspectTransactionForensics,
  type AccountSponsorSnapshot,
  type EvidenceDecision,
  type EvidenceRecord,
} from './forensics.js';

// ============================================================================
// CLI Types & Constants
// ============================================================================

export type VerifyMode = 'preflight' | 'baseline' | 'firewall' | 'all';

export interface VerifyCliOptions {
  mode: VerifyMode;
  broadcast: boolean;
  freshControl: boolean;
  writeProof: boolean;
  writePreview: boolean;
  caseFilter: string | null;
}

interface PaymentContextStruct {
  chainId: bigint;
  sender: string;
  nonce: bigint;
  gasLimit: bigint;
  maxFeePerGas: bigint;
  effectivePriorityFeePerGas: bigint;
  calls: Array<{ to: string; value: bigint; data: string }>;
  payerData: string;
}

interface RuleOnChain {
  enabled: boolean;
  authMode: number;
  maxGas: bigint;
  maxFeePerGas: bigint;
  minDataLen: number;
  maxDataLen: number;
}

interface CaseExecutionParams {
  caseName: string;
  fileName: string;
  family: string;
  sponsorKind: 'challenge' | 'firewall';
  sponsorAddress: string;
  senderWallet: Wallet;
  target: string;
  calldata: string;
  value?: bigint;
  gasLimit: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  payerData: string;
  voucherId?: string;
  expectedClassifications: ReadonlyArray<EvidenceRecord['classification']>;
  expectedReasonNames?: readonly string[];
  extraNotes?: string[];
  controlWalletB?: Wallet | null;
}

const EVIDENCE_DIR = path.join(PROJECT_ROOT, 'evidence');
const B_CONTROL_FILE = 'b-control.json';

const REF_APP_IFACE = new Interface(REFERENCE_APP_ABI);
const FIREWALL_IFACE = new Interface(FIREWALL_SPONSOR_ABI);
const CHALLENGE_IFACE = new Interface(CHALLENGE_SPONSOR_ABI);

const CALLDATA_RUN_0 = REF_APP_IFACE.encodeFunctionData('run', [0n]);
const CALLDATA_RUN_7 = REF_APP_IFACE.encodeFunctionData('run', [7n]);
const CALLDATA_PING = REF_APP_IFACE.encodeFunctionData('ping', []);

const CASE_ORDER: readonly string[] = [
  'BASELINE-B1-run0',
  'BASELINE-CTRL-B',
  'CTRL-B',
  'A1-spoof-C',
  'A1b-wrong-sender-voucher',
  'A2-selector-tamper',
  'A3-target-tamper',
  'A4-nonzero-value',
  'A5-gas-cap-exceeded',
  'A6-nonce-outside-window',
  'A7-epoch-revoked',
  'B1-firewall-run0',
  'B2-approved-run7',
  'B3-1-approved-0x53',
  'B3-2-direct-willpay-self',
  'B3-3-direct-willpay-spoof',
  'B3-4-declined-run0',
  'B3-5-approved-run7',
];

// ============================================================================
// Argument Parsing
// ============================================================================

function printUsage(): void {
  console.log(`FirewallSponsor — Pharos Atlantic Track 1 Boundary Verifier

Usage:
  npm run verify -- [options]

Options:
  --mode=preflight|baseline|firewall|all   Suite to run (default: all)
  --broadcast                              Broadcast real transactions to Atlantic (default: DRY-RUN)
  --fresh-control                          Send a fresh Account B control tx instead of reusing evidence/b-control.json
  --write-preview                          Write DRY_RUN_PREVIEW JSON files under evidence/ (txHash is always null)
  --write-proof                            Regenerate SUBMISSION_PROOF.md and FEE_ATTRIBUTION.md from real evidence/*.json
  --case=<CASE_NAME>                       Run only a single named boundary case (e.g. --case=B1-firewall-run0)
  -h, --help                               Show this help message
`);
}

export function parseCliArgs(argv: readonly string[]): VerifyCliOptions {
  let mode: VerifyMode = 'all';
  let broadcast = false;
  let freshControl = false;
  let writeProof = false;
  let writePreview = false;
  let caseFilter: string | null = null;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '-h' || arg === '--help') {
      printUsage();
      process.exit(0);
    } else if (arg === '--broadcast') {
      broadcast = true;
    } else if (arg === '--fresh-control') {
      freshControl = true;
    } else if (arg === '--write-proof') {
      writeProof = true;
    } else if (arg === '--write-preview') {
      writePreview = true;
    } else if (arg.startsWith('--mode=')) {
      const val = arg.slice('--mode='.length).trim();
      if (val !== 'preflight' && val !== 'baseline' && val !== 'firewall' && val !== 'all') {
        throw new Error(`Invalid --mode value "${val}". Expected preflight|baseline|firewall|all.`);
      }
      mode = val;
    } else if (arg === '--mode') {
      const next = (argv[i + 1] ?? '').trim();
      if (next !== 'preflight' && next !== 'baseline' && next !== 'firewall' && next !== 'all') {
        throw new Error(`Invalid --mode value "${next}". Expected preflight|baseline|firewall|all.`);
      }
      mode = next;
      i += 1;
    } else if (arg.startsWith('--case=')) {
      caseFilter = arg.slice('--case='.length).trim() || null;
    } else if (arg === '--case') {
      caseFilter = (argv[i + 1] ?? '').trim() || null;
      i += 1;
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }

  return { mode, broadcast, freshControl, writeProof, writePreview, caseFilter };
}

// ============================================================================
// File & Formatting Utilities
// ============================================================================

function ensureEvidenceDir(): void {
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
}

function writeEvidenceJson(fileName: string, payload: unknown): string {
  ensureEvidenceDir();
  const fullPath = path.join(EVIDENCE_DIR, fileName);
  const serialized = redactSecrets(JSON.stringify(payload, null, 2) + '\n');
  fs.writeFileSync(fullPath, serialized, 'utf8');
  return fullPath;
}

function tryReadEvidenceRecord(fileName: string): EvidenceRecord | null {
  const fullPath = path.join(EVIDENCE_DIR, fileName);
  if (!fs.existsSync(fullPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(fullPath, 'utf8')) as Partial<EvidenceRecord>;
    if (
      typeof raw.case === 'string' &&
      typeof raw.classification === 'string' &&
      raw.senderBalance &&
      raw.sponsorBudget
    ) {
      return raw as EvidenceRecord;
    }
  } catch {
    return null;
  }
  return null;
}

function isRealOnChainRecord(record: EvidenceRecord | null): record is EvidenceRecord {
  if (!record) return false;
  if (record.classification === 'DRY_RUN_PREVIEW') return false;
  if (!record.txHash || !/^0x[0-9a-fA-F]{64}$/.test(record.txHash)) return false;
  return true;
}

function fmtPros(weiStr: string | bigint | null | undefined): string {
  if (weiStr === null || weiStr === undefined) return 'n/a';
  const val = typeof weiStr === 'bigint' ? weiStr : BigInt(weiStr);
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const str = formatEther(abs);
  const trimmed = str.includes('.') ? str.replace(/\.?0+$/, '') || '0' : str;
  return `${neg ? '-' : ''}${trimmed}`;
}

function fmtGwei(weiStr: string | bigint | null | undefined): string {
  if (weiStr === null || weiStr === undefined) return 'n/a';
  const val = typeof weiStr === 'bigint' ? weiStr : BigInt(weiStr);
  const str = formatUnits(val, 'gwei');
  return str.includes('.') ? str.replace(/\.?0+$/, '') || '0' : str;
}

function shortAddr(addr: string): string {
  if (addr.length < 12) return addr;
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function shortHash(hash: string | null): string {
  if (!hash) return 'n/a';
  if (hash.length < 14) return hash;
  return `${hash.slice(0, 10)}...${hash.slice(-6)}`;
}

function reasonNameFromCode(code: number): string {
  return REASON_NAMES[code] ?? `Unknown(${code})`;
}

// ============================================================================
// On-Chain Read Helpers
// ============================================================================

async function resolveFeeParams(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  feeCapWei?: bigint,
): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }> {
  const defaultMaxFee = parseUnits(config.gas.defaultMaxFeeGwei, 'gwei');
  const defaultTip = parseUnits(config.gas.defaultTipGwei, 'gwei');

  let liveGasPrice = defaultMaxFee;
  try {
    const rawHex = (await rpc.call('eth_gasPrice', [])) as string;
    liveGasPrice = BigInt(rawHex);
  } catch {
    liveGasPrice = defaultMaxFee;
  }

  let maxFeePerGas = liveGasPrice > defaultMaxFee ? liveGasPrice : defaultMaxFee;
  if (feeCapWei !== undefined && feeCapWei > 0n && maxFeePerGas > feeCapWei) {
    maxFeePerGas = feeCapWei;
  }
  const maxPriorityFeePerGas =
    defaultTip <= maxFeePerGas ? defaultTip : maxFeePerGas;

  return { maxFeePerGas, maxPriorityFeePerGas };
}

async function estimateSponsoredGasLimit(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  sender: string,
  target: string,
  data: string,
  maxGasCap: bigint,
  expectTargetRevert: boolean,
): Promise<bigint> {
  const fallback = BigInt(config.gas.fallbackGasLimit);
  if (expectTargetRevert) {
    return fallback <= maxGasCap ? fallback : maxGasCap;
  }
  try {
    const estHex = (await rpc.call('eth_estimateGas', [{ from: sender, to: target, data }])) as string;
    const est = BigInt(estHex);
    const bufferedTarget = (est * BigInt(config.gas.estimateBufferBps)) / 10_000n;
    // Account for willPay overhead (voucher ecrecover + arg checks + per-sender storage writes)
    const withSponsorOverhead = bufferedTarget + 110_000n;
    const candidate = withSponsorOverhead > fallback ? withSponsorOverhead : fallback;
    return candidate <= maxGasCap ? candidate : maxGasCap;
  } catch {
    return fallback <= maxGasCap ? fallback : maxGasCap;
  }
}

async function readFirewallRule(
  rpc: AtlanticRpc,
  firewallSponsor: string,
  target: string,
  selector: string,
): Promise<RuleOnChain> {
  const data = FIREWALL_IFACE.encodeFunctionData('getRule', [target, selector]);
  const raw = (await rpc.call('eth_call', [{ to: firewallSponsor, data }, 'latest'])) as string;
  const decoded = FIREWALL_IFACE.decodeFunctionResult('getRule', raw);
  const rule = decoded[0] as {
    enabled: boolean;
    authMode: bigint;
    maxGas: bigint;
    maxFeePerGas: bigint;
    minDataLen: bigint;
    maxDataLen: bigint;
  };
  return {
    enabled: Boolean(rule.enabled),
    authMode: Number(rule.authMode),
    maxGas: BigInt(rule.maxGas),
    maxFeePerGas: BigInt(rule.maxFeePerGas),
    minDataLen: Number(rule.minDataLen),
    maxDataLen: Number(rule.maxDataLen),
  };
}

async function readSenderEpoch(
  rpc: AtlanticRpc,
  firewallSponsor: string,
  account: string,
): Promise<number> {
  const data = FIREWALL_IFACE.encodeFunctionData('senderEpoch', [account]);
  const raw = (await rpc.call('eth_call', [{ to: firewallSponsor, data }, 'latest'])) as string;
  const decoded = FIREWALL_IFACE.decodeFunctionResult('senderEpoch', raw);
  return Number(decoded[0]);
}

async function readGlobalMaxFeePerGas(
  rpc: AtlanticRpc,
  firewallSponsor: string,
): Promise<bigint> {
  const data = FIREWALL_IFACE.encodeFunctionData('globalMaxFeePerGas', []);
  const raw = (await rpc.call('eth_call', [{ to: firewallSponsor, data }, 'latest'])) as string;
  const decoded = FIREWALL_IFACE.decodeFunctionResult('globalMaxFeePerGas', raw);
  return BigInt(decoded[0]);
}

async function readBudgetWei(
  rpc: AtlanticRpc,
  sponsorAddress: string,
  account: string,
): Promise<bigint | null> {
  try {
    const data = FIREWALL_IFACE.encodeFunctionData('remainingBudgetWei', [account]);
    const raw = (await rpc.call('eth_call', [{ to: sponsorAddress, data }, 'latest'])) as string;
    const decoded = FIREWALL_IFACE.decodeFunctionResult('remainingBudgetWei', raw);
    return BigInt(decoded[0]);
  } catch {
    return null;
  }
}

async function queryPreSendDecision(
  rpc: AtlanticRpc,
  sponsorKind: 'challenge' | 'firewall',
  sponsorAddress: string,
  ctx: PaymentContextStruct,
  blockNumber: number,
): Promise<EvidenceDecision> {
  const blockTag = `0x${blockNumber.toString(16)}`;
  const source = `checkPayment at pre-send block ${blockNumber}`;
  try {
    if (sponsorKind === 'firewall') {
      const data = FIREWALL_IFACE.encodeFunctionData('checkPayment', [ctx]);
      const raw = (await rpc.call('eth_call', [{ to: sponsorAddress, data }, blockTag])) as string;
      const decoded = FIREWALL_IFACE.decodeFunctionResult('checkPayment', raw);
      const reasonCode = Number(decoded[0]);
      const failedArgIndex = Number(decoded[1]);
      return {
        reason: reasonNameFromCode(reasonCode),
        reasonCode,
        failedArgIndex: reasonCode === 10 ? failedArgIndex : null,
        source,
      };
    }

    const data = CHALLENGE_IFACE.encodeFunctionData('checkPayment', [ctx]);
    const raw = (await rpc.call('eth_call', [{ to: sponsorAddress, data }, blockTag])) as string;
    const decoded = CHALLENGE_IFACE.decodeFunctionResult('checkPayment', raw);
    const decisionCode = Number(decoded[0]);
    return {
      reason: decisionCode === 0 ? 'Approved' : `ChallengeDeclined(${decisionCode})`,
      reasonCode: decisionCode,
      failedArgIndex: null,
      source,
    };
  } catch (err) {
    const clean = redactError(err);
    return {
      reason: `CheckPaymentError(${clean.code})`,
      reasonCode: null,
      failedArgIndex: null,
      source: `${source} (failed: ${clean.message})`,
    };
  }
}

function buildValidVoucher(params: {
  issuerWallet: Wallet;
  chainId: number;
  verifyingContract: string;
  sender: string;
  target: string;
  selector: string;
  nonceFrom: bigint;
  nonceUntil: bigint;
  epoch: number;
  maxGasLimit: bigint;
  maxFeePerGas: bigint;
  budgetWei: bigint;
  dataHash?: string;
}): SignedVoucher {
  const ctx = {
    chainId: BigInt(params.chainId),
    verifyingContract: params.verifyingContract,
    sender: params.sender,
    target: params.target,
    selector: params.selector,
  };
  const payload = {
    nonceFrom: params.nonceFrom,
    nonceUntil: params.nonceUntil,
    epoch: params.epoch,
    maxGasLimit: params.maxGasLimit,
    maxFeePerGas: params.maxFeePerGas,
    budgetWei: params.budgetWei,
    dataHash: params.dataHash ?? ZeroHash,
  };
  const signed = signVoucher(params.issuerWallet, ctx, payload);
  // Offline self-check: decode packed 158-byte voucher & confirm digest matches voucherId
  const decoded = decodePackedVoucher(signed.payerData);
  const recomputed = computeVoucherDigest(ctx, decoded);
  if (recomputed !== signed.voucherId) {
    throw new Error('Voucher offline self-check mismatch');
  }
  return signed;
}

// ============================================================================
// Core 0x53 Case Runner (Dry-Run & Broadcast)
// ============================================================================

async function runSponsoredCase(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  opts: VerifyCliOptions,
  params: CaseExecutionParams,
): Promise<EvidenceRecord> {
  const senderAddr = getAddress(params.senderWallet.address);
  const sponsorAddr = getAddress(params.sponsorAddress);
  const targetAddr = getAddress(params.target);
  const value = params.value ?? 0n;
  const notes: string[] = [...(params.extraNotes ?? [])];

  console.log(
    `\n--- [${params.caseName}] (${params.family}) sender=${shortAddr(senderAddr)} sponsor=${shortAddr(sponsorAddr)} ---`,
  );

  // Check pending tx cap before proceeding
  const pendingStatus = await rpc.checkPendingCap(senderAddr);
  if (pendingStatus.atCap) {
    throw new Error(
      `Account ${senderAddr} is at Atlantic pending tx cap (${pendingStatus.inFlightCount.toString()} in-flight). Wait for pending txs to mine.`,
    );
  }
  if (pendingStatus.nearCap) {
    notes.push(`Warning: sender had ${pendingStatus.inFlightCount.toString()} pending txs.`);
  }

  // Capture Account B budget before case if tracking isolation
  const bBeforeBudget =
    params.controlWalletB &&
    getAddress(params.controlWalletB.address) !== senderAddr
      ? await readBudgetWei(rpc, sponsorAddr, params.controlWalletB.address)
      : null;

  const beforeSnap: AccountSponsorSnapshot = await captureSnapshot(rpc, {
    sender: senderAddr,
    sponsor: sponsorAddr,
    voucherId: params.voucherId,
    sponsorRegistry: config.contracts.sponsorRegistry,
  });

  const nonce = BigInt(beforeSnap.pendingNonce);
  const ctx: PaymentContextStruct = {
    chainId: BigInt(config.network.chainId),
    sender: senderAddr,
    nonce,
    gasLimit: params.gasLimit,
    maxFeePerGas: params.maxFeePerGas,
    effectivePriorityFeePerGas: params.maxPriorityFeePerGas,
    calls: [{ to: targetAddr, value, data: params.calldata }],
    payerData: params.payerData,
  };

  const decision = await queryPreSendDecision(
    rpc,
    params.sponsorKind,
    sponsorAddr,
    ctx,
    beforeSnap.blockNumber,
  );

  if (
    params.expectedReasonNames &&
    params.expectedReasonNames.length > 0 &&
    !params.expectedReasonNames.includes(decision.reason)
  ) {
    notes.push(
      `Pre-send checkPayment returned "${decision.reason}" (expected one of: ${params.expectedReasonNames.join(', ')}).`,
    );
  }

  // Offline sign & decode roundtrip verification (even in DRY-RUN!)
  const signed = signSponsoredTransaction(params.senderWallet, {
    chainId: BigInt(config.network.chainId),
    nonce,
    maxPriorityFeePerGas: params.maxPriorityFeePerGas,
    maxFeePerGas: params.maxFeePerGas,
    gasLimit: params.gasLimit,
    to: targetAddr,
    value,
    data: params.calldata,
    payer: sponsorAddr,
    payerData: params.payerData,
  });
  const decoded = decodeSponsoredTransaction(signed.raw);
  if (decoded.sender !== senderAddr) {
    throw new Error(`0x53 offline self-check failed: recovered ${decoded.sender} != ${senderAddr}`);
  }

  console.log(
    `  Pre-send checkPayment: ${decision.reason}` +
      (decision.reasonCode !== null ? ` (code=${decision.reasonCode})` : '') +
      (decision.failedArgIndex !== null ? ` [failedArgIndex=${decision.failedArgIndex}]` : ''),
  );
  console.log(
    `  Sender balance=${fmtPros(beforeSnap.senderBalanceWei)} PROS | nonce=${nonce.toString()} | sponsorBudget=${fmtPros(beforeSnap.sponsorBudgetWei)} PROS`,
  );

  // DRY-RUN mode: never broadcast, never write fake tx hashes
  if (!opts.broadcast) {
    notes.push(
      `DRY_RUN_PREVIEW: 0x53 envelope signed & RLP-decoded offline (${signed.raw.length / 2 - 1} bytes); NOT broadcast.`,
    );
    const previewRecord = buildEvidenceRecord({
      caseName: params.caseName,
      family: params.family,
      sponsor: sponsorAddr,
      sender: senderAddr,
      txHash: null,
      blockNumber: null,
      txType: '0x53',
      status: null,
      gasLimit: params.gasLimit,
      gasUsed: null,
      effectiveGasPrice: null,
      actualGasFeeWei: null,
      decision,
      senderBalanceBeforeWei: beforeSnap.senderBalanceWei,
      senderBalanceAfterWei: beforeSnap.senderBalanceWei,
      senderBalanceBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsorBudgetAccount: senderAddr,
      sponsorBudgetBeforeWei: beforeSnap.sponsorBudgetWei,
      sponsorBudgetAfterWei: beforeSnap.sponsorBudgetWei,
      sponsorBudgetBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsoredLog: null,
      feeBearer: 'unknown',
      classification: 'DRY_RUN_PREVIEW',
      explorerBaseUrl: config.network.explorerUrl,
      notes,
    });

    if (opts.writePreview) {
      const outPath = writeEvidenceJson(params.fileName, previewRecord);
      console.log(`  [DRY-RUN] Preview written to ${path.relative(PROJECT_ROOT, outPath)}`);
    } else {
      console.log('  [DRY-RUN] Not broadcast (pass --broadcast to send to Atlantic).');
    }
    return previewRecord;
  }

  // BROADCAST mode: submit raw 0x53 transaction via JSON-RPC
  let txHash: string;
  try {
    txHash = (await rpc.call('eth_sendRawTransaction', [signed.raw])) as string;
    console.log(`  Broadcasted 0x53 tx: ${txHash}`);
  } catch (err) {
    const clean = redactError(err);
    console.error(`  [REJECTED_BEFORE_INCLUSION] ${clean.code}: ${clean.message}`);
    const rejectedRecord = buildEvidenceRecord({
      caseName: params.caseName,
      family: params.family,
      sponsor: sponsorAddr,
      sender: senderAddr,
      txHash: null,
      blockNumber: null,
      txType: '0x53',
      status: null,
      gasLimit: params.gasLimit,
      gasUsed: null,
      effectiveGasPrice: null,
      actualGasFeeWei: null,
      decision,
      senderBalanceBeforeWei: beforeSnap.senderBalanceWei,
      senderBalanceAfterWei: beforeSnap.senderBalanceWei,
      senderBalanceBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsorBudgetAccount: senderAddr,
      sponsorBudgetBeforeWei: beforeSnap.sponsorBudgetWei,
      sponsorBudgetAfterWei: beforeSnap.sponsorBudgetWei,
      sponsorBudgetBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsoredLog: null,
      feeBearer: 'unknown',
      classification: 'REJECTED_BEFORE_INCLUSION',
      explorerBaseUrl: config.network.explorerUrl,
      notes,
      error: `${clean.code}: ${clean.message}`,
    });
    writeEvidenceJson(params.fileName, rejectedRecord);
    return rejectedRecord;
  }

  // Wait for receipt & run full block-boundary forensics
  const forensics = await inspectTransactionForensics(rpc, config, txHash, {
    sponsor: sponsorAddr,
    sender: senderAddr,
    voucherId: params.voucherId,
    beforeSnapshot: beforeSnap,
    waitForReceipt: true,
    timeoutSeconds: config.gas.receiptTimeoutSeconds,
  });

  if (forensics.classification.warnings.length > 0) {
    notes.push(...forensics.classification.warnings);
  }

  // Verify Account B isolation after broadcast
  if (
    params.controlWalletB &&
    bBeforeBudget !== null &&
    getAddress(params.controlWalletB.address) !== senderAddr
  ) {
    const bAfterBudget = await readBudgetWei(rpc, sponsorAddr, params.controlWalletB.address);
    if (bAfterBudget !== null && bAfterBudget !== bBeforeBudget) {
      notes.push(
        `CRITICAL: Account B budget changed during ${params.caseName}: ${bBeforeBudget.toString()} -> ${bAfterBudget.toString()}`,
      );
    } else if (bAfterBudget !== null) {
      notes.push(`Account B control budget verified unchanged (${bAfterBudget.toString()} wei).`);
    }
  }

  if (!params.expectedClassifications.includes(forensics.classification.classification)) {
    notes.push(
      `Classification "${forensics.classification.classification}" differed from expected [${params.expectedClassifications.join(', ')}].`,
    );
  }

  const record = buildEvidenceRecord({
    caseName: params.caseName,
    family: params.family,
    sponsor: sponsorAddr,
    sender: senderAddr,
    txHash,
    blockNumber: forensics.blockNumber,
    txType: forensics.classification.txTypeHex,
    status: forensics.classification.statusHex,
    gasLimit: forensics.gasLimit ?? params.gasLimit,
    gasUsed: forensics.receipt ? forensics.classification.gasUsed : null,
    effectiveGasPrice: forensics.receipt ? forensics.classification.effectiveGasPrice : null,
    actualGasFeeWei: forensics.receipt ? forensics.classification.actualGasFeeWei : null,
    decision,
    senderBalanceBeforeWei: forensics.senderBalanceBeforeWei,
    senderBalanceAfterWei: forensics.senderBalanceAfterWei,
    senderBalanceBlocks: forensics.balanceBlocks,
    sponsorBudgetAccount: senderAddr,
    sponsorBudgetBeforeWei: forensics.sponsorBudgetBeforeWei,
    sponsorBudgetAfterWei: forensics.sponsorBudgetAfterWei,
    sponsorBudgetBlocks: forensics.budgetBlocks,
    sponsoredLog: forensics.classification.sponsoredLog,
    feeBearer: forensics.classification.feeBearer,
    classification: forensics.classification.classification,
    explorerBaseUrl: config.network.explorerUrl,
    notes,
  });

  const outPath = writeEvidenceJson(params.fileName, record);
  console.log(
    `  Result: ${record.classification} | feeBearer=${record.feeBearer} | status=${record.status ?? 'null'} | senderDelta=${fmtPros(record.senderBalance.delta)} PROS | log=${record.sponsoredLog?.kind ?? 'none'}`,
  );
  console.log(`  Saved: ${path.relative(PROJECT_ROOT, outPath)}`);
  return record;
}

// ============================================================================
// Direct Standard EIP-1559 (type 0x02) `willPay(ctx)` Runner (Boundary B3)
// ============================================================================

async function runDirectWillPayStandardTx(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  opts: VerifyCliOptions,
  params: {
    caseName: string;
    fileName: string;
    firewallSponsor: string;
    senderWallet: Wallet;
    ctx: PaymentContextStruct;
    budgetAccountToWatch: string;
    maxFeePerGas: bigint;
    maxPriorityFeePerGas: bigint;
    extraNotes?: string[];
  },
): Promise<EvidenceRecord> {
  const senderAddr = getAddress(params.senderWallet.address);
  const sponsorAddr = getAddress(params.firewallSponsor);
  const watchedAccount = getAddress(params.budgetAccountToWatch);
  const notes: string[] = [...(params.extraNotes ?? [])];

  console.log(
    `\n--- [${params.caseName}] (B) DIRECT type 0x02 willPay(ctx) sender=${shortAddr(senderAddr)} ctx.sender=${shortAddr(params.ctx.sender)} ---`,
  );

  const calldata = FIREWALL_IFACE.encodeFunctionData('willPay', [params.ctx]);
  if (!calldata.toLowerCase().startsWith(WILLPAY_SELECTOR.toLowerCase())) {
    throw new Error(`Encoded willPay selector mismatch: expected ${WILLPAY_SELECTOR}`);
  }

  const beforeSnap = await captureSnapshot(rpc, {
    sender: senderAddr,
    sponsor: sponsorAddr,
    sponsorRegistry: config.contracts.sponsorRegistry,
  });
  const watchedBeforeBudget = await readBudgetWei(rpc, sponsorAddr, watchedAccount);

  // Static preview via eth_call from senderAddr
  let staticWillPayResult: boolean | null = null;
  try {
    const raw = (await rpc.call('eth_call', [
      { from: senderAddr, to: sponsorAddr, data: calldata },
      `0x${beforeSnap.blockNumber.toString(16)}`,
    ])) as string;
    const decoded = FIREWALL_IFACE.decodeFunctionResult('willPay', raw);
    staticWillPayResult = Boolean(decoded[0]);
  } catch (err) {
    notes.push(`Static eth_call willPay error: ${redactError(err).message}`);
  }

  const decision: EvidenceDecision = {
    reason:
      staticWillPayResult === true
        ? 'DirectWillPayReturnedTrue'
        : staticWillPayResult === false
          ? 'DirectWillPayReturnedFalse'
          : 'DirectWillPayCallError',
    reasonCode: staticWillPayResult === true ? 0 : staticWillPayResult === false ? 20 : null,
    failedArgIndex: null,
    source: `eth_call willPay(ctx) from ${shortAddr(senderAddr)} at block ${beforeSnap.blockNumber}`,
  };

  const gasLimit = 180_000n;
  console.log(`  Static willPay(ctx) return=${String(staticWillPayResult)}`);

  if (!opts.broadcast) {
    notes.push('DRY_RUN_PREVIEW: Direct type 0x02 willPay(ctx) call not broadcast.');
    const preview = buildEvidenceRecord({
      caseName: params.caseName,
      family: 'B',
      sponsor: sponsorAddr,
      sender: senderAddr,
      txHash: null,
      blockNumber: null,
      txType: '0x02',
      status: null,
      gasLimit,
      gasUsed: null,
      effectiveGasPrice: null,
      actualGasFeeWei: null,
      decision,
      senderBalanceBeforeWei: beforeSnap.senderBalanceWei,
      senderBalanceAfterWei: beforeSnap.senderBalanceWei,
      senderBalanceBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsorBudgetAccount: watchedAccount,
      sponsorBudgetBeforeWei: watchedBeforeBudget,
      sponsorBudgetAfterWei: watchedBeforeBudget,
      sponsorBudgetBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsoredLog: null,
      feeBearer: 'unknown',
      classification: 'DRY_RUN_PREVIEW',
      explorerBaseUrl: config.network.explorerUrl,
      notes,
    });
    if (opts.writePreview) {
      writeEvidenceJson(params.fileName, preview);
    }
    return preview;
  }

  const connected = params.senderWallet.connect(rpc.provider);
  let txHash: string;
  try {
    const resp = await connected.sendTransaction({
      to: sponsorAddr,
      data: calldata,
      value: 0n,
      gasLimit,
      maxFeePerGas: params.maxFeePerGas,
      maxPriorityFeePerGas: params.maxPriorityFeePerGas,
      type: 2,
    });
    txHash = resp.hash;
    console.log(`  Broadcasted direct type 0x02 tx: ${txHash}`);
  } catch (err) {
    const clean = redactError(err);
    console.error(`  [REJECTED_BEFORE_INCLUSION] ${clean.code}: ${clean.message}`);
    const rejected = buildEvidenceRecord({
      caseName: params.caseName,
      family: 'B',
      sponsor: sponsorAddr,
      sender: senderAddr,
      txHash: null,
      blockNumber: null,
      txType: '0x02',
      status: null,
      gasLimit,
      gasUsed: null,
      effectiveGasPrice: null,
      actualGasFeeWei: null,
      decision,
      senderBalanceBeforeWei: beforeSnap.senderBalanceWei,
      senderBalanceAfterWei: beforeSnap.senderBalanceWei,
      senderBalanceBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsorBudgetAccount: watchedAccount,
      sponsorBudgetBeforeWei: watchedBeforeBudget,
      sponsorBudgetAfterWei: watchedBeforeBudget,
      sponsorBudgetBlocks: [beforeSnap.blockNumber, beforeSnap.blockNumber],
      sponsoredLog: null,
      feeBearer: 'unknown',
      classification: 'REJECTED_BEFORE_INCLUSION',
      explorerBaseUrl: config.network.explorerUrl,
      notes,
      error: `${clean.code}: ${clean.message}`,
    });
    writeEvidenceJson(params.fileName, rejected);
    return rejected;
  }

  const forensics = await inspectTransactionForensics(rpc, config, txHash, {
    sponsor: sponsorAddr,
    sender: senderAddr,
    beforeSnapshot: beforeSnap,
    waitForReceipt: true,
    timeoutSeconds: config.gas.receiptTimeoutSeconds,
  });

  const watchedAfterBudget = await readBudgetWei(rpc, sponsorAddr, watchedAccount);
  const record = buildEvidenceRecord({
    caseName: params.caseName,
    family: 'B',
    sponsor: sponsorAddr,
    sender: senderAddr,
    txHash,
    blockNumber: forensics.blockNumber,
    txType: forensics.classification.txTypeHex,
    status: forensics.classification.statusHex,
    gasLimit: forensics.gasLimit ?? gasLimit,
    gasUsed: forensics.receipt ? forensics.classification.gasUsed : null,
    effectiveGasPrice: forensics.receipt ? forensics.classification.effectiveGasPrice : null,
    actualGasFeeWei: forensics.receipt ? forensics.classification.actualGasFeeWei : null,
    decision,
    senderBalanceBeforeWei: forensics.senderBalanceBeforeWei,
    senderBalanceAfterWei: forensics.senderBalanceAfterWei,
    senderBalanceBlocks: forensics.balanceBlocks,
    sponsorBudgetAccount: watchedAccount,
    sponsorBudgetBeforeWei: watchedBeforeBudget,
    sponsorBudgetAfterWei: watchedAfterBudget,
    sponsorBudgetBlocks: [
      beforeSnap.blockNumber,
      forensics.blockNumber ?? beforeSnap.blockNumber,
    ],
    sponsoredLog: forensics.classification.sponsoredLog,
    feeBearer: forensics.classification.feeBearer,
    classification: forensics.classification.classification,
    explorerBaseUrl: config.network.explorerUrl,
    notes: [...notes, ...forensics.classification.warnings],
  });

  const outPath = writeEvidenceJson(params.fileName, record);
  console.log(
    `  Result: ${record.classification} | feeBearer=${record.feeBearer} | senderDelta=${fmtPros(record.senderBalance.delta)} PROS | watchedBudget(${shortAddr(watchedAccount)}): ${fmtPros(watchedBeforeBudget)} -> ${fmtPros(watchedAfterBudget)} PROS`,
  );
  console.log(`  Saved: ${path.relative(PROJECT_ROOT, outPath)}`);
  return record;
}

// ============================================================================
// Suite Runners
// ============================================================================

function shouldRunCase(opts: VerifyCliOptions, caseName: string): boolean {
  if (!opts.caseFilter) return true;
  return opts.caseFilter.toLowerCase() === caseName.toLowerCase();
}

async function runBaselineSuite(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  opts: VerifyCliOptions,
): Promise<EvidenceRecord[]> {
  console.log('\n================================================================');
  console.log(' SUITE 1: BASELINE (ChallengeSponsor vs ReferenceApp)');
  console.log('================================================================');

  const records: EvidenceRecord[] = [];
  const challengeSponsor = config.contracts.challengeSponsor;
  const referenceApp = config.contracts.referenceApp;

  const walletA = tryLoadWalletFromEnv('PRIVATE_KEY_A');
  const walletB = tryLoadWalletFromEnv('PRIVATE_KEY_B');

  if (!walletA) {
    console.warn('[baseline] PRIVATE_KEY_A is not configured; skipping BASELINE-B1-run0.');
  } else if (shouldRunCase(opts, 'BASELINE-B1-run0')) {
    const { maxFeePerGas, maxPriorityFeePerGas } = await resolveFeeParams(rpc, config);
    const gasLimit = BigInt(config.gas.fallbackGasLimit);
    const rec = await runSponsoredCase(rpc, config, opts, {
      caseName: 'BASELINE-B1-run0',
      fileName: 'baseline-b1-run0.json',
      family: 'BASELINE',
      sponsorKind: 'challenge',
      sponsorAddress: challengeSponsor,
      senderWallet: walletA,
      target: referenceApp,
      calldata: CALLDATA_RUN_0,
      gasLimit,
      maxFeePerGas,
      maxPriorityFeePerGas,
      payerData: '0x',
      expectedClassifications: ['APPROVED_REVERTED'],
      expectedReasonNames: ['Approved'],
      extraNotes: [
        'Baseline revert-griefing demonstration: ChallengeSponsor approves run(0), target reverts ZeroInput(), sponsor pays gas and burns Account A quota.',
      ],
      controlWalletB: walletB,
    });
    records.push(rec);
  }

  if (!walletB) {
    console.warn('[baseline] PRIVATE_KEY_B is not configured; skipping BASELINE-CTRL-B.');
  } else if (shouldRunCase(opts, 'BASELINE-CTRL-B')) {
    const existingBaselineCtrl = tryReadEvidenceRecord('baseline-ctrl-b.json');
    if (
      !opts.freshControl &&
      isRealOnChainRecord(existingBaselineCtrl) &&
      existingBaselineCtrl.classification === 'APPROVED_SUCCESS'
    ) {
      console.log(
        `\n--- [BASELINE-CTRL-B] Reusing existing evidence/baseline-ctrl-b.json (tx=${existingBaselineCtrl.txHash}) ---`,
      );
      records.push(existingBaselineCtrl);
    } else if (opts.broadcast && !opts.freshControl && opts.caseFilter !== 'BASELINE-CTRL-B') {
      console.log(
        '\n--- [BASELINE-CTRL-B] Skipped during broadcast to keep Account B clean on ChallengeSponsor (pass --fresh-control or --case=BASELINE-CTRL-B to run) ---',
      );
    } else {
      const { maxFeePerGas, maxPriorityFeePerGas } = await resolveFeeParams(rpc, config);
      const gasLimit = await estimateSponsoredGasLimit(
        rpc,
        config,
        walletB.address,
        referenceApp,
        CALLDATA_RUN_7,
        BigInt(config.policyDefaults.referenceAppMaxGas),
        false,
      );
      const rec = await runSponsoredCase(rpc, config, opts, {
        caseName: 'BASELINE-CTRL-B',
        fileName: 'baseline-ctrl-b.json',
        family: 'BASELINE',
        sponsorKind: 'challenge',
        sponsorAddress: challengeSponsor,
        senderWallet: walletB,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: '0x',
        expectedClassifications: ['APPROVED_SUCCESS'],
        expectedReasonNames: ['Approved'],
        extraNotes: ['Clean Account B baseline control transaction on ChallengeSponsor.'],
      });
      records.push(rec);
    }
  }

  return records;
}

async function runFirewallSuite(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  opts: VerifyCliOptions,
): Promise<EvidenceRecord[]> {
  console.log('\n================================================================');
  console.log(' SUITE 2: FIREWALLSPONSOR (Control + A1..A7 + B1..B3)');
  console.log('================================================================');

  const firewallSponsor = config.firewallSponsorAddress;
  if (!firewallSponsor) {
    console.warn(
      '[firewall] FIREWALL_SPONSOR_ADDRESS is not set in .env. Deploy FirewallSponsor first (`npm run deploy -- --broadcast`) and populate FIREWALL_SPONSOR_ADDRESS.',
    );
    return [];
  }

  const code = (await rpc.call('eth_getCode', [firewallSponsor, 'latest'])) as string;
  if (!code || code === '0x') {
    throw new Error(
      `FIREWALL_SPONSOR_ADDRESS (${firewallSponsor}) has no deployed bytecode on Pharos Atlantic.`,
    );
  }

  const walletA = tryLoadWalletFromEnv('PRIVATE_KEY_A');
  const walletB = tryLoadWalletFromEnv('PRIVATE_KEY_B');
  const walletC = tryLoadWalletFromEnv('PRIVATE_KEY_C');
  const walletIssuer = tryLoadWalletFromEnv('PRIVATE_KEY_ISSUER');
  const walletOperator =
    tryLoadWalletFromEnv('PRIVATE_KEY_OPERATOR') ??
    tryLoadWalletFromEnv('PRIVATE_KEY_DEPLOYER');

  if (!walletA || !walletB || !walletC || !walletIssuer) {
    const missing = [
      !walletA ? 'PRIVATE_KEY_A' : null,
      !walletB ? 'PRIVATE_KEY_B' : null,
      !walletC ? 'PRIVATE_KEY_C' : null,
      !walletIssuer ? 'PRIVATE_KEY_ISSUER' : null,
    ].filter(Boolean);
    throw new Error(
      `Missing required wallet env var(s) for FirewallSponsor suite: ${missing.join(', ')}`,
    );
  }

  const referenceApp = config.contracts.referenceApp;
  const runSelector = config.policyDefaults.referenceAppRunSelector;
  const unauthorizedTarget =
    config.contracts.challengeSponsor || config.contracts.sponsorRegistry;

  const [rule, globalCap] = await Promise.all([
    readFirewallRule(rpc, firewallSponsor, referenceApp, runSelector),
    readGlobalMaxFeePerGas(rpc, firewallSponsor),
  ]);

  const effectiveFeeCap = rule.maxFeePerGas > 0n ? rule.maxFeePerGas : globalCap;
  const ruleMaxGas =
    rule.maxGas > 0n ? rule.maxGas : BigInt(config.policyDefaults.referenceAppMaxGas);
  const { maxFeePerGas, maxPriorityFeePerGas } = await resolveFeeParams(
    rpc,
    config,
    effectiveFeeCap,
  );
  const windowSize = BigInt(config.policyDefaults.defaultVoucherWindowSize);
  const voucherBudgetWei = parseUnits('0.05', 'ether'); // ample session voucher cap

  console.log(
    `[firewall] Contract=${firewallSponsor} | rule.enabled=${rule.enabled} | authMode=${rule.authMode} | maxGas=${ruleMaxGas.toString()} | feeCap=${fmtGwei(effectiveFeeCap)} gwei | txMaxFee=${fmtGwei(maxFeePerGas)} gwei`,
  );

  const records: EvidenceRecord[] = [];
  const voucherParamsBase = {
    issuerWallet: walletIssuer,
    chainId: config.network.chainId,
    verifyingContract: firewallSponsor,
    target: referenceApp,
    selector: runSelector,
    maxGasLimit: ruleMaxGas,
    maxFeePerGas: effectiveFeeCap > maxFeePerGas ? effectiveFeeCap : maxFeePerGas,
    budgetWei: voucherBudgetWei,
  };

  // --------------------------------------------------------------------------
  // CTRL-B (Account B clean control, persisted in evidence/b-control.json)
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'CTRL-B')) {
    const existingB = tryReadEvidenceRecord(B_CONTROL_FILE);
    const canReuseB =
      !opts.freshControl &&
      isRealOnChainRecord(existingB) &&
      existingB.classification === 'APPROVED_SUCCESS' &&
      existingB.sponsor.toLowerCase() === firewallSponsor.toLowerCase() &&
      existingB.sender.toLowerCase() === walletB.address.toLowerCase();

    if (canReuseB) {
      console.log(
        `\n--- [CTRL-B] Reusing existing evidence/${B_CONTROL_FILE} (tx=${existingB.txHash}) — pass --fresh-control to re-send ---`,
      );
      records.push(existingB);
    } else {
      const [snapB, epochB] = await Promise.all([
        captureSnapshot(rpc, { sender: walletB.address, sponsor: firewallSponsor }),
        readSenderEpoch(rpc, firewallSponsor, walletB.address),
      ]);
      const nonceB = BigInt(snapB.pendingNonce);
      const voucherB = buildValidVoucher({
        ...voucherParamsBase,
        sender: walletB.address,
        nonceFrom: nonceB,
        nonceUntil: nonceB + windowSize,
        epoch: epochB,
      });
      const gasLimit = await estimateSponsoredGasLimit(
        rpc,
        config,
        walletB.address,
        referenceApp,
        CALLDATA_RUN_7,
        ruleMaxGas,
        false,
      );
      records.push(
        await runSponsoredCase(rpc, config, opts, {
          caseName: 'CTRL-B',
          fileName: B_CONTROL_FILE,
          family: 'CTRL',
          sponsorKind: 'firewall',
          sponsorAddress: firewallSponsor,
          senderWallet: walletB,
          target: referenceApp,
          calldata: CALLDATA_RUN_7,
          gasLimit,
          maxFeePerGas,
          maxPriorityFeePerGas,
          payerData: voucherB.payerData,
          voucherId: voucherB.voucherId,
          expectedClassifications: ['APPROVED_SUCCESS'],
          expectedReasonNames: ['Approved'],
          extraNotes: ['Clean Account B control tx on FirewallSponsor; reused unless --fresh-control.'],
        }),
      );
    }
  }

  // Helper to build a fresh valid voucher for Account A at A's current on-chain nonce & epoch
  const makeFreshVoucherForA = async (): Promise<{
    voucher: SignedVoucher;
    nonceA: bigint;
    epochA: number;
  }> => {
    const [snapA, epochA] = await Promise.all([
      captureSnapshot(rpc, { sender: walletA.address, sponsor: firewallSponsor }),
      readSenderEpoch(rpc, firewallSponsor, walletA.address),
    ]);
    const nonceA = BigInt(snapA.pendingNonce);
    const voucher = buildValidVoucher({
      ...voucherParamsBase,
      sender: walletA.address,
      nonceFrom: nonceA,
      nonceUntil: nonceA + windowSize,
      epoch: epochA,
    });
    return { voucher, nonceA, epochA };
  };

  // --------------------------------------------------------------------------
  // A1-spoof-C: Account C presents A's valid voucher
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A1-spoof-C')) {
    const [snapA, snapC, epochA] = await Promise.all([
      captureSnapshot(rpc, { sender: walletA.address, sponsor: firewallSponsor }),
      captureSnapshot(rpc, { sender: walletC.address, sponsor: firewallSponsor }),
      readSenderEpoch(rpc, firewallSponsor, walletA.address),
    ]);
    const maxNonce = BigInt(Math.max(snapA.pendingNonce, snapC.pendingNonce));
    const voucherForA = buildValidVoucher({
      ...voucherParamsBase,
      sender: walletA.address,
      nonceFrom: 0n,
      nonceUntil: maxNonce + windowSize,
      epoch: epochA,
    });
    const gasLimit = BigInt(config.gas.fallbackGasLimit);
    const expectedReasons =
      rule.authMode === 1 ? ['BadSignature'] : ['NoBudget', 'BadSignature'];

    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A1-spoof-C',
        fileName: 'a1-spoof-c.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletC,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucherForA.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: expectedReasons,
        extraNotes: [
          'Account C presents a valid voucher signed for Account A; declined (NoBudget in BUDGET_AND_VOUCHER or BadSignature in VOUCHER_ONLY), C pays gas, A & B budgets untouched.',
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A1b-wrong-sender-voucher: Budgeted Account A presents a voucher signed for C
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A1b-wrong-sender-voucher')) {
    const [snapA, epochA] = await Promise.all([
      captureSnapshot(rpc, { sender: walletA.address, sponsor: firewallSponsor }),
      readSenderEpoch(rpc, firewallSponsor, walletA.address),
    ]);
    const nonceA = BigInt(snapA.pendingNonce);
    const voucherForC = buildValidVoucher({
      ...voucherParamsBase,
      sender: walletC.address, // signed for C, presented by budgeted A
      nonceFrom: nonceA,
      nonceUntil: nonceA + windowSize,
      epoch: epochA,
    });
    const gasLimit = BigInt(config.gas.fallbackGasLimit);
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A1b-wrong-sender-voucher',
        fileName: 'a1b-wrong-sender-voucher.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucherForC.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['BadSignature'],
        extraNotes: [
          'Cryptographic sender binding proof: budgeted Account A presents a voucher signed for Account C -> BadSignature (18) because ctx.sender is bound into the EIP-712 digest.',
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A2-selector-tamper: Account A calls ReferenceApp.ping()
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A2-selector-tamper')) {
    const { voucher } = await makeFreshVoucherForA();
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A2-selector-tamper',
        fileName: 'a2-selector-tamper.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_PING,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['NoRule'],
        extraNotes: ['Selector allowlist boundary: ReferenceApp.ping() (0x5c36b186) is not enabled -> NoRule (6).'],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A3-target-tamper: Account A calls unauthorized target contract
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A3-target-tamper')) {
    const { voucher } = await makeFreshVoucherForA();
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A3-target-tamper',
        fileName: 'a3-target-tamper.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: unauthorizedTarget,
        calldata: CALLDATA_RUN_7,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['NoRule'],
        extraNotes: [
          `Target allowlist boundary: calling unauthorized target ${unauthorizedTarget} -> NoRule (6).`,
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A4-nonzero-value: Account A sends value = 1 wei to ReferenceApp.run(7)
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A4-nonzero-value')) {
    const { voucher } = await makeFreshVoucherForA();
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A4-nonzero-value',
        fileName: 'a4-nonzero-value.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        value: 1n,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['NonZeroValue'],
        extraNotes: ['Zero-value boundary: msg.value=1 wei rejected with NonZeroValue (4).'],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A5-gas-cap-exceeded: Account A sends gasLimit = maxGas + 50_000
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A5-gas-cap-exceeded')) {
    const { voucher } = await makeFreshVoucherForA();
    const overCapGas = ruleMaxGas + 50_000n;
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A5-gas-cap-exceeded',
        fileName: 'a5-gas-cap-exceeded.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit: overCapGas,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['GasCapExceeded'],
        extraNotes: [
          `Per-tx gas cap boundary: gasLimit=${overCapGas.toString()} > rule.maxGas=${ruleMaxGas.toString()} -> GasCapExceeded (7).`,
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A6-nonce-outside-window: Voucher window [nonce+10, nonce+15] excludes current nonce
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A6-nonce-outside-window')) {
    const [snapA, epochA] = await Promise.all([
      captureSnapshot(rpc, { sender: walletA.address, sponsor: firewallSponsor }),
      readSenderEpoch(rpc, firewallSponsor, walletA.address),
    ]);
    const nonceA = BigInt(snapA.pendingNonce);
    const futureVoucher = buildValidVoucher({
      ...voucherParamsBase,
      sender: walletA.address,
      nonceFrom: nonceA + 10n,
      nonceUntil: nonceA + 15n,
      epoch: epochA,
    });
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A6-nonce-outside-window',
        fileName: 'a6-nonce-outside-window.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: futureVoucher.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['NonceOutsideWindow'],
        extraNotes: [
          `Nonce-window boundary: current nonce=${nonceA.toString()} outside voucher [${(nonceA + 10n).toString()}, ${(nonceA + 15n).toString()}] -> NonceOutsideWindow (15).`,
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // A7-epoch-revoked: Operator bumps senderEpoch(A), A reuses old-epoch voucher
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'A7-epoch-revoked')) {
    const [snapA, currentEpochA] = await Promise.all([
      captureSnapshot(rpc, { sender: walletA.address, sponsor: firewallSponsor }),
      readSenderEpoch(rpc, firewallSponsor, walletA.address),
    ]);
    const nonceA = BigInt(snapA.pendingNonce);

    let voucherForA7: SignedVoucher;
    const extraNotes: string[] = [];

    if (opts.broadcast) {
      if (!walletOperator) {
        throw new Error(
          'A7-epoch-revoked requires PRIVATE_KEY_OPERATOR (or PRIVATE_KEY_DEPLOYER) to call bumpSenderEpoch(A) in --broadcast mode.',
        );
      }
      // Sign voucher at OLD epoch BEFORE operator bumps it
      voucherForA7 = buildValidVoucher({
        ...voucherParamsBase,
        sender: walletA.address,
        nonceFrom: nonceA,
        nonceUntil: nonceA + windowSize,
        epoch: currentEpochA,
      });

      console.log(
        `\n--- [A7-epoch-revoked] Operator calling bumpSenderEpoch(${shortAddr(walletA.address)}) (epoch ${currentEpochA} -> ${currentEpochA + 1}) ---`,
      );
      const bumpData = FIREWALL_IFACE.encodeFunctionData('bumpSenderEpoch', [walletA.address]);
      const bumpTx = await walletOperator.connect(rpc.provider).sendTransaction({
        to: firewallSponsor,
        data: bumpData,
        value: 0n,
        maxFeePerGas,
        maxPriorityFeePerGas,
        type: 2,
      });
      const bumpReceipt = await bumpTx.wait();
      const newEpochA = await readSenderEpoch(rpc, firewallSponsor, walletA.address);
      extraNotes.push(
        `Operator bumped senderEpoch(A) from ${currentEpochA} to ${newEpochA} in tx ${bumpReceipt?.hash ?? bumpTx.hash}; A then presented old epoch=${currentEpochA} voucher -> VoucherEpochRevoked (14).`,
      );
    } else {
      // Dry-run: do not mutate chain; test mismatched epoch against live checkPayment
      const mismatchedEpoch = currentEpochA === 0 ? 1 : currentEpochA - 1;
      voucherForA7 = buildValidVoucher({
        ...voucherParamsBase,
        sender: walletA.address,
        nonceFrom: nonceA,
        nonceUntil: nonceA + windowSize,
        epoch: mismatchedEpoch,
      });
      extraNotes.push(
        `DRY-RUN: Tested mismatched voucher epoch=${mismatchedEpoch} against live senderEpoch(A)=${currentEpochA}. In --broadcast mode, operator first calls bumpSenderEpoch(A) and A reuses the pre-bump epoch=${currentEpochA} voucher.`,
      );
    }

    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'A7-epoch-revoked',
        fileName: 'a7-epoch-revoked.json',
        family: 'A',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucherForA7.payerData,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['VoucherEpochRevoked'],
        extraNotes,
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // B1-firewall-run0: Account A calls ReferenceApp.run(0) -> ArgRuleFailed(0), DECLINED!
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'B1-firewall-run0')) {
    const { voucher } = await makeFreshVoucherForA();
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'B1-firewall-run0',
        fileName: 'b1-firewall-run0.json',
        family: 'B',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_0,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        voucherId: voucher.voucherId,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['ArgRuleFailed'],
        extraNotes: [
          'Revert-firewall hero proof (side-by-side vs BASELINE-B1-run0): FirewallSponsor inspects arg[0] != 0 inside willPay, declines with ArgRuleFailed(index=0), emits NO Sponsored log, leaves A budget UNCHANGED, and forces sender A to pay gas.',
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // B2-approved-run7: Account A calls ReferenceApp.run(7) -> APPROVED_SUCCESS!
  // --------------------------------------------------------------------------
  if (shouldRunCase(opts, 'B2-approved-run7')) {
    const { voucher } = await makeFreshVoucherForA();
    const gasLimit = await estimateSponsoredGasLimit(
      rpc,
      config,
      walletA.address,
      referenceApp,
      CALLDATA_RUN_7,
      ruleMaxGas,
      false,
    );
    records.push(
      await runSponsoredCase(rpc, config, opts, {
        caseName: 'B2-approved-run7',
        fileName: 'b2-approved-run7.json',
        family: 'B',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        voucherId: voucher.voucherId,
        expectedClassifications: ['APPROVED_SUCCESS'],
        expectedReasonNames: ['Approved'],
        extraNotes: [
          `Valid calldata run(7) with current-epoch voucher -> APPROVED_SUCCESS, senderDelta=0, expected budget reserve=${(gasLimit * maxFeePerGas).toString()} wei.`,
        ],
        controlWalletB: walletB,
      }),
    );
  }

  // --------------------------------------------------------------------------
  // B3-interleaved-direct-willpay: 5-leg interleaved sequence + B isolation proof
  // --------------------------------------------------------------------------
  if (
    shouldRunCase(opts, 'B3-interleaved-direct-willpay') ||
    (opts.caseFilter !== null && opts.caseFilter.toUpperCase().startsWith('B3-'))
  ) {
    console.log('\n=== [B3-interleaved-direct-willpay] Starting 5-leg interleaved sequence ===');
    const bBudgetBeforeB3 = await readBudgetWei(rpc, firewallSponsor, walletB.address);
    const b3Records: EvidenceRecord[] = [];
    const gasLimitRun7 = await estimateSponsoredGasLimit(
      rpc,
      config,
      walletA.address,
      referenceApp,
      CALLDATA_RUN_7,
      ruleMaxGas,
      false,
    );
    const fallbackGas = BigInt(config.gas.fallbackGasLimit);

    // Leg 1: Approved 0x53 run(7)
    if (shouldRunCase(opts, 'B3-interleaved-direct-willpay') || shouldRunCase(opts, 'B3-1-approved-0x53')) {
      const { voucher } = await makeFreshVoucherForA();
      const rec = await runSponsoredCase(rpc, config, opts, {
        caseName: 'B3-1-approved-0x53',
        fileName: 'b3-1-approved-0x53.json',
        family: 'B',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit: gasLimitRun7,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        voucherId: voucher.voucherId,
        expectedClassifications: ['APPROVED_SUCCESS'],
        expectedReasonNames: ['Approved'],
        extraNotes: ['B3 Leg 1/5: Approved 0x53 tx before direct willPay calls.'],
        controlWalletB: walletB,
      });
      b3Records.push(rec);
      records.push(rec);
    }

    // Leg 2: Direct self-paid standard tx calling FirewallSponsor.willPay(ctx) with ctx.sender = A
    if (shouldRunCase(opts, 'B3-interleaved-direct-willpay') || shouldRunCase(opts, 'B3-2-direct-willpay-self')) {
      const { voucher, nonceA } = await makeFreshVoucherForA();
      const selfCtx: PaymentContextStruct = {
        chainId: BigInt(config.network.chainId),
        sender: getAddress(walletA.address),
        nonce: nonceA,
        gasLimit: gasLimitRun7,
        maxFeePerGas,
        effectivePriorityFeePerGas: maxPriorityFeePerGas,
        calls: [{ to: getAddress(referenceApp), value: 0n, data: CALLDATA_RUN_7 }],
        payerData: voucher.payerData,
      };
      const rec = await runDirectWillPayStandardTx(rpc, config, opts, {
        caseName: 'B3-2-direct-willpay-self',
        fileName: 'b3-2-direct-willpay-self.json',
        firewallSponsor,
        senderWallet: walletA,
        ctx: selfCtx,
        budgetAccountToWatch: walletA.address,
        maxFeePerGas,
        maxPriorityFeePerGas,
        extraNotes: [
          'B3 Leg 2/5: Direct standard type 0x02 tx calling willPay(ctx) with ctx.sender == msg.sender (A). Sender A pays gas (SELF_PAID_STANDARD_TX) and only touches A own slot.',
        ],
      });
      b3Records.push(rec);
      records.push(rec);
    }

    // Leg 3: Direct self-paid standard tx calling FirewallSponsor.willPay(ctx) with ctx.sender = B (spoof!)
    if (shouldRunCase(opts, 'B3-interleaved-direct-willpay') || shouldRunCase(opts, 'B3-3-direct-willpay-spoof')) {
      const [snapB, epochB] = await Promise.all([
        captureSnapshot(rpc, { sender: walletB.address, sponsor: firewallSponsor }),
        readSenderEpoch(rpc, firewallSponsor, walletB.address),
      ]);
      const nonceB = BigInt(snapB.pendingNonce);
      const validVoucherB = buildValidVoucher({
        ...voucherParamsBase,
        sender: walletB.address,
        nonceFrom: nonceB,
        nonceUntil: nonceB + windowSize,
        epoch: epochB,
      });
      const spoofCtx: PaymentContextStruct = {
        chainId: BigInt(config.network.chainId),
        sender: getAddress(walletB.address), // Account A attempting to spoof ctx.sender = B
        nonce: nonceB,
        gasLimit: gasLimitRun7,
        maxFeePerGas,
        effectivePriorityFeePerGas: maxPriorityFeePerGas,
        calls: [{ to: getAddress(referenceApp), value: 0n, data: CALLDATA_RUN_7 }],
        payerData: validVoucherB.payerData,
      };
      const rec = await runDirectWillPayStandardTx(rpc, config, opts, {
        caseName: 'B3-3-direct-willpay-spoof',
        fileName: 'b3-3-direct-willpay-spoof.json',
        firewallSponsor,
        senderWallet: walletA,
        ctx: spoofCtx,
        budgetAccountToWatch: walletB.address,
        maxFeePerGas,
        maxPriorityFeePerGas,
        extraNotes: [
          'B3 Leg 3/5: Direct standard type 0x02 spoof where Account A calls willPay(ctx) with ctx.sender=B and a valid B voucher -> returns false (ctx.sender != msg.sender), NO Sponsored log, B budget UNCHANGED, A pays gas.',
        ],
      });
      b3Records.push(rec);
      records.push(rec);
    }

    // Leg 4: Declined 0x53 run(0)
    if (shouldRunCase(opts, 'B3-interleaved-direct-willpay') || shouldRunCase(opts, 'B3-4-declined-run0')) {
      const { voucher } = await makeFreshVoucherForA();
      const rec = await runSponsoredCase(rpc, config, opts, {
        caseName: 'B3-4-declined-run0',
        fileName: 'b3-4-declined-run0.json',
        family: 'B',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_0,
        gasLimit: fallbackGas,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        voucherId: voucher.voucherId,
        expectedClassifications: ['DECLINED'],
        expectedReasonNames: ['ArgRuleFailed'],
        extraNotes: ['B3 Leg 4/5: Declined 0x53 run(0) interleaved after direct willPay calls.'],
        controlWalletB: walletB,
      });
      b3Records.push(rec);
      records.push(rec);
    }

    // Leg 5: Approved 0x53 run(7)
    if (shouldRunCase(opts, 'B3-interleaved-direct-willpay') || shouldRunCase(opts, 'B3-5-approved-run7')) {
      const { voucher } = await makeFreshVoucherForA();
      const rec = await runSponsoredCase(rpc, config, opts, {
        caseName: 'B3-5-approved-run7',
        fileName: 'b3-5-approved-run7.json',
        family: 'B',
        sponsorKind: 'firewall',
        sponsorAddress: firewallSponsor,
        senderWallet: walletA,
        target: referenceApp,
        calldata: CALLDATA_RUN_7,
        gasLimit: gasLimitRun7,
        maxFeePerGas,
        maxPriorityFeePerGas,
        payerData: voucher.payerData,
        voucherId: voucher.voucherId,
        expectedClassifications: ['APPROVED_SUCCESS'],
        expectedReasonNames: ['Approved'],
        extraNotes: ['B3 Leg 5/5: Approved 0x53 run(7) proving clean sponsorship continues post-interleave.'],
        controlWalletB: walletB,
      });
      b3Records.push(rec);
      records.push(rec);
    }

    const bBudgetAfterB3 = await readBudgetWei(rpc, firewallSponsor, walletB.address);
    const bUntouched =
      bBudgetBeforeB3 !== null && bBudgetAfterB3 !== null && bBudgetBeforeB3 === bBudgetAfterB3;

    console.log(
      `=== [B3-interleaved-direct-willpay] Account B budget: before=${fmtPros(bBudgetBeforeB3)} PROS | after=${fmtPros(bBudgetAfterB3)} PROS | untouched=${String(bUntouched)} ===`,
    );

    if (opts.broadcast || opts.writePreview) {
      writeEvidenceJson('b3-interleaved-summary.json', {
        case: 'B3-interleaved-direct-willpay',
        mode: opts.broadcast ? 'BROADCAST' : 'DRY_RUN_PREVIEW',
        sponsor: firewallSponsor,
        controlAccountB: getAddress(walletB.address),
        controlBudgetBeforeWei: bBudgetBeforeB3?.toString() ?? null,
        controlBudgetAfterWei: bBudgetAfterB3?.toString() ?? null,
        controlBudgetUntouched: bUntouched,
        legs: b3Records.map((r) => ({
          case: r.case,
          txHash: r.txHash,
          type: r.type,
          status: r.status,
          feeBearer: r.feeBearer,
          classification: r.classification,
        })),
      });
    }
  }

  return records;
}

// ============================================================================
// Proof Markdown Generators (--write-proof)
// ============================================================================

export function loadRealEvidenceRecords(evidenceDir: string = EVIDENCE_DIR): EvidenceRecord[] {
  if (!fs.existsSync(evidenceDir)) return [];
  const files = fs.readdirSync(evidenceDir).filter((f) => f.endsWith('.json'));
  const records: EvidenceRecord[] = [];

  for (const file of files) {
    try {
      const parsed = JSON.parse(
        fs.readFileSync(path.join(evidenceDir, file), 'utf8'),
      ) as Partial<EvidenceRecord>;
      if (
        typeof parsed.case === 'string' &&
        typeof parsed.classification === 'string' &&
        parsed.senderBalance &&
        parsed.sponsorBudget &&
        isRealOnChainRecord(parsed as EvidenceRecord)
      ) {
        records.push(parsed as EvidenceRecord);
      }
    } catch {
      // skip non-record files
    }
  }

  records.sort((a, b) => {
    const idxA = CASE_ORDER.indexOf(a.case);
    const idxB = CASE_ORDER.indexOf(b.case);
    if (idxA !== -1 && idxB !== -1) return idxA - idxB;
    if (idxA !== -1) return -1;
    if (idxB !== -1) return 1;
    return a.case.localeCompare(b.case);
  });

  return records;
}

function computeBudgetDeltaPros(rec: EvidenceRecord): string {
  if (rec.sponsorBudget.before === null || rec.sponsorBudget.after === null) return 'n/a';
  const delta = BigInt(rec.sponsorBudget.after) - BigInt(rec.sponsorBudget.before);
  return fmtPros(delta);
}

export function generateSubmissionProofMarkdown(
  config: AtlanticConfig,
  records: readonly EvidenceRecord[],
): string {
  const baselineB1 = records.find((r) => r.case === 'BASELINE-B1-run0');
  const firewallB1 = records.find((r) => r.case === 'B1-firewall-run0');

  const lines: string[] = [
    '# SUBMISSION_PROOF.md — Pharos Atlantic Track 1 Verification Proof',
    '',
    'Generated strictly from verified on-chain `evidence/*.json` records (zero dry-run or synthetic hashes).',
    '',
    '## 1. Network & Contract Addresses',
    '',
    '| Component | Address / Value |',
    '|---|---|',
    `| Network | ${config.network.name} (${config.network.version}), Chain ID \`${config.network.chainId}\` |`,
    `| Explorer | ${config.network.explorerUrl} |`,
    `| \`FirewallSponsor\` | \`${config.firewallSponsorAddress ?? 'UNSET'}\` |`,
    `| \`ChallengeSponsor\` (Baseline) | \`${config.contracts.challengeSponsor}\` |`,
    `| \`ReferenceApp\` | \`${config.contracts.referenceApp}\` |`,
    `| \`SponsorRegistry\` | \`${config.contracts.sponsorRegistry}\` |`,
    '',
    '## 2. Side-by-Side Revert Firewall Proof (`ReferenceApp.run(0)`)',
    '',
  ];

  if (baselineB1 || firewallB1) {
    lines.push(
      '| Metric | Baseline (`ChallengeSponsor`) | `FirewallSponsor` |',
      '|---|---|---|',
      `| Case | \`${baselineB1?.case ?? 'missing'}\` | \`${firewallB1?.case ?? 'missing'}\` |`,
      `| Pre-send \`checkPayment\` | \`${baselineB1?.decision.reason ?? 'n/a'}\` | \`${firewallB1 ? `${firewallB1.decision.reason}(arg=${firewallB1.decision.failedArgIndex ?? 'n/a'})` : 'n/a'}\` |`,
      `| Tx Status | \`${baselineB1?.status ?? 'n/a'}\` | \`${firewallB1?.status ?? 'n/a'}\` |`,
      `| Sponsor Approval Log | \`${baselineB1?.sponsoredLog?.kind ?? 'none'}\` | \`${firewallB1?.sponsoredLog?.kind ?? 'none'}\` |`,
      `| Sender Balance Delta (PROS) | \`${baselineB1 ? fmtPros(baselineB1.senderBalance.delta) : 'n/a'}\` | \`${firewallB1 ? fmtPros(firewallB1.senderBalance.delta) : 'n/a'}\` |`,
      `| Sponsor Budget Delta (PROS) | \`${baselineB1 ? computeBudgetDeltaPros(baselineB1) : 'n/a'}\` | \`${firewallB1 ? computeBudgetDeltaPros(firewallB1) : 'n/a'}\` |`,
      `| Verified Fee Bearer | **${baselineB1?.feeBearer ?? 'n/a'}** | **${firewallB1?.feeBearer ?? 'n/a'}** |`,
      `| Classification | \`${baselineB1?.classification ?? 'n/a'}\` | \`${firewallB1?.classification ?? 'n/a'}\` |`,
      `| Explorer Link | ${baselineB1?.explorer ? `[${shortHash(baselineB1.txHash)}](${baselineB1.explorer})` : 'n/a'} | ${firewallB1?.explorer ? `[${shortHash(firewallB1.txHash)}](${firewallB1.explorer})` : 'n/a'} |`,
      '',
    );
  } else {
    lines.push('_Run both `BASELINE-B1-run0` and `B1-firewall-run0` with `--broadcast` to populate side-by-side comparison._', '');
  }

  lines.push(
    '## 3. Complete Boundary Verification Matrix',
    '',
    '| Case | Family | Sponsor | Type | Status | Pre-Send Decision | Sponsor Log | Sender Delta (PROS) | Budget Delta (PROS) | Fee Bearer | Classification | Tx |',
    '|---|---|---|---|---|---|---|---|---|---|---|---|',
  );

  for (const r of records) {
    const decisionLabel =
      r.decision.failedArgIndex !== null
        ? `${r.decision.reason}[${r.decision.failedArgIndex}]`
        : r.decision.reason;
    const txCell = r.explorer
      ? `[${shortHash(r.txHash)}](${r.explorer})`
      : `\`${shortHash(r.txHash)}\``;
    lines.push(
      `| \`${r.case}\` | ${r.family} | \`${shortAddr(r.sponsor)}\` | \`${r.type}\` | \`${r.status ?? 'null'}\` | \`${decisionLabel}\` | \`${r.sponsoredLog?.kind ?? 'none'}\` | \`${fmtPros(r.senderBalance.delta)}\` | \`${computeBudgetDeltaPros(r)}\` | **${r.feeBearer}** | \`${r.classification}\` | ${txCell} |`,
    );
  }

  lines.push('');
  return lines.join('\n');
}

export function generateFeeAttributionMarkdown(
  config: AtlanticConfig,
  records: readonly EvidenceRecord[],
): string {
  const lines: string[] = [
    '# FEE_ATTRIBUTION.md — Cryptographic & Balance-Delta Fee Attribution Audit',
    '',
    '## 1. Attribution Methodology (Pharos Atlantic v0.19.0)',
    '',
    'On Pharos Atlantic, a declined type `0x53` transaction receipt may still include the sponsor address in the receipt `payer` metadata field, and shared sponsor vault balances can fluctuate across concurrent transactions. Therefore, fee attribution in this audit **never trusts `receipt.payer` or shared vault balance alone**. Every transaction is classified strictly from:',
    '',
    '1. **Transaction type**: standard (`0x00`/`0x01`/`0x02`) transactions are always `SELF_PAID_STANDARD_TX` (`feeBearer = sender`).',
    '2. **Receipt status** (`0x1` vs `0x0`).',
    '3. **Block-boundary sender balance delta**: `bal(block) - bal(block - 1)` compared against `actualGasFeeWei = gasUsed * effectiveGasPrice`.',
    '4. **Topic0-decoded sponsor approval logs** (`FirewallSponsor.Sponsored` or `ChallengeSponsor.QuotaReserved`), which persist on-chain **only** when `willPay` returned `true` (rolling back completely on `false`, revert, or OOG).',
    '',
    `- Network: ${config.network.name} (Chain ID \`${config.network.chainId}\`)`,
    `- Audited Transactions: ${records.length}`,
    '',
    '## 2. Per-Transaction Fee Attribution Table',
    '',
    '| Case | Block | Type | Status | Gas Used | Eff. Gas Price (gwei) | Actual Fee (wei) | Sender Delta (wei) | Delta Proof | Sponsor Log | Fee Bearer | Classification | Tx |',
    '|---|---|---|---|---:|---:|---:|---:|---|---|---|---|---|',
  ];

  for (const r of records) {
    const actualFee = r.actualGasFeeWei !== null ? BigInt(r.actualGasFeeWei) : null;
    const senderDelta = BigInt(r.senderBalance.delta);
    let deltaProof = 'n/a';
    if (actualFee !== null) {
      if (senderDelta === 0n) {
        deltaProof = 'delta == 0 (sponsor paid)';
      } else if (senderDelta === -actualFee) {
        deltaProof = 'delta == -actualFee (sender paid)';
      } else {
        deltaProof = `delta != 0 / -actualFee`;
      }
    }
    const txCell = r.explorer
      ? `[${shortHash(r.txHash)}](${r.explorer})`
      : `\`${shortHash(r.txHash)}\``;

    lines.push(
      `| \`${r.case}\` | ${r.blockNumber ?? 'n/a'} | \`${r.type}\` | \`${r.status ?? 'null'}\` | ${r.gasUsed ?? 'n/a'} | ${fmtGwei(r.effectiveGasPrice)} | ${r.actualGasFeeWei ?? 'n/a'} | ${r.senderBalance.delta} | ${deltaProof} | \`${r.sponsoredLog?.kind ?? 'none'}\` | **${r.feeBearer}** | \`${r.classification}\` | ${txCell} |`,
    );
  }

  const ctrlB = records.find((r) => r.case === 'CTRL-B');
  lines.push(
    '',
    '## 3. Clean Control Account B Summary',
    '',
    ctrlB
      ? `- \`CTRL-B\` verified on-chain: tx [${shortHash(ctrlB.txHash)}](${ctrlB.explorer ?? '#'}), block \`${ctrlB.blockNumber ?? 'n/a'}\`, \`classification=${ctrlB.classification}\`, \`feeBearer=${ctrlB.feeBearer}\`, \`senderDelta=${ctrlB.senderBalance.delta} wei\`.`
      : '- `CTRL-B` not yet present in `evidence/*.json`.',
    '',
  );

  return lines.join('\n');
}

function writeProofArtifacts(config: AtlanticConfig): void {
  const realRecords = loadRealEvidenceRecords(EVIDENCE_DIR);
  if (realRecords.length === 0) {
    console.warn(
      '[write-proof] No real on-chain evidence JSON files found under evidence/ (DRY_RUN_PREVIEW records are excluded). Skipping SUBMISSION_PROOF.md and FEE_ATTRIBUTION.md.',
    );
    return;
  }

  const submissionProofPath = path.join(PROJECT_ROOT, 'SUBMISSION_PROOF.md');
  const feeAttributionPath = path.join(PROJECT_ROOT, 'FEE_ATTRIBUTION.md');

  fs.writeFileSync(
    submissionProofPath,
    redactSecrets(generateSubmissionProofMarkdown(config, realRecords)),
    'utf8',
  );
  fs.writeFileSync(
    feeAttributionPath,
    redactSecrets(generateFeeAttributionMarkdown(config, realRecords)),
    'utf8',
  );

  console.log(
    `[write-proof] Generated SUBMISSION_PROOF.md and FEE_ATTRIBUTION.md from ${realRecords.length} verified on-chain evidence record(s).`,
  );
}

// ============================================================================
// Preflight Bridge & Main Entrypoint
// ============================================================================

function logPreflightSummary(label: string, pf: PreflightResult): void {
  const vaultSummary = pf.vault.available
    ? `locked=${fmtPros(pf.vault.lockedWei)} PROS, maxGasPrice=${fmtGwei(pf.vault.maxGasPriceWei)} gwei, paused=${String(pf.vault.paused)}, pendingExit=${fmtPros(pf.vault.pendingExitWei)} PROS`
    : 'unavailable';
  console.log(
    `[preflight:${label}] sponsor=${shortAddr(pf.sponsor)} sender=${shortAddr(pf.sender)} approved=${String(pf.approved)} agreed=${String(pf.decisionAgreed)}`,
  );
  console.log(`  Vault: ${vaultSummary}`);
  console.log(
    `  Gas: limit=${pf.gas.gasLimit.toString()} maxFee=${fmtGwei(pf.gas.maxFeePerGasWei)} gwei upfrontReserve=${fmtPros(pf.gas.upfrontReserveWei)} PROS`,
  );
  console.log(
    `  Decisions: checkPayment=${pf.checkPayment.reason ?? 'n/a'} (code=${pf.checkPayment.reasonCode ?? 'n/a'}) | willPay=${String(pf.willPay.approved)}`,
  );
  for (const w of pf.warnings) {
    console.warn(`  [warn] ${w}`);
  }
}

async function runPreflightChecks(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
): Promise<PreflightResult[]> {
  console.log('\n================================================================');
  console.log(' PREFLIGHT: Vault Health, Pending Cap & Dual Policy Simulation');
  console.log('================================================================');

  const results: PreflightResult[] = [];
  const walletA = tryLoadWalletFromEnv('PRIVATE_KEY_A');
  const walletIssuer = tryLoadWalletFromEnv('PRIVATE_KEY_ISSUER');
  const senderAddr = walletA
    ? getAddress(walletA.address)
    : '0x0000000000000000000000000000000000000001';

  // 1. ChallengeSponsor preflight
  const challengePf = await runPreflight(rpc, config, {
    sender: senderAddr,
    target: config.contracts.referenceApp,
    data: CALLDATA_RUN_7,
    sponsor: config.contracts.challengeSponsor,
  });
  logPreflightSummary('ChallengeSponsor:run(7)', challengePf);
  results.push(challengePf);

  // 2. FirewallSponsor preflight (if deployed)
  if (config.firewallSponsorAddress) {
    const code = (await rpc.call('eth_getCode', [config.firewallSponsorAddress, 'latest'])) as string;
    if (code && code !== '0x') {
      let payerData = '0x';
      if (walletA && walletIssuer) {
        try {
          const [snapA, epochA, rule, globalCap] = await Promise.all([
            captureSnapshot(rpc, { sender: walletA.address, sponsor: config.firewallSponsorAddress }),
            readSenderEpoch(rpc, config.firewallSponsorAddress, walletA.address),
            readFirewallRule(
              rpc,
              config.firewallSponsorAddress,
              config.contracts.referenceApp,
              config.policyDefaults.referenceAppRunSelector,
            ),
            readGlobalMaxFeePerGas(rpc, config.firewallSponsorAddress),
          ]);
          const effectiveFeeCap = rule.maxFeePerGas > 0n ? rule.maxFeePerGas : globalCap;
          const ruleMaxGas =
            rule.maxGas > 0n ? rule.maxGas : BigInt(config.policyDefaults.referenceAppMaxGas);
          const nonceA = BigInt(snapA.pendingNonce);
          const signedV = buildValidVoucher({
            issuerWallet: walletIssuer,
            chainId: config.network.chainId,
            verifyingContract: config.firewallSponsorAddress,
            sender: walletA.address,
            target: config.contracts.referenceApp,
            selector: config.policyDefaults.referenceAppRunSelector,
            nonceFrom: nonceA,
            nonceUntil: nonceA + BigInt(config.policyDefaults.defaultVoucherWindowSize),
            epoch: epochA,
            maxGasLimit: ruleMaxGas,
            maxFeePerGas: effectiveFeeCap,
            budgetWei: parseUnits('0.05', 'ether'),
          });
          payerData = signedV.payerData;
        } catch (err) {
          console.warn(`[preflight] Could not pre-sign voucher for FirewallSponsor: ${redactError(err).message}`);
        }
      }

      const fwRun7 = await runPreflight(rpc, config, {
        sender: senderAddr,
        target: config.contracts.referenceApp,
        data: CALLDATA_RUN_7,
        sponsor: config.firewallSponsorAddress,
        payerData,
      });
      logPreflightSummary('FirewallSponsor:run(7)', fwRun7);
      results.push(fwRun7);

      const fwRun0 = await runPreflight(rpc, config, {
        sender: senderAddr,
        target: config.contracts.referenceApp,
        data: CALLDATA_RUN_0,
        sponsor: config.firewallSponsorAddress,
        payerData,
        gasLimit: BigInt(config.gas.fallbackGasLimit),
      });
      logPreflightSummary('FirewallSponsor:run(0)', fwRun0);
      results.push(fwRun0);
    } else {
      console.warn(
        `[preflight] FIREWALL_SPONSOR_ADDRESS (${config.firewallSponsorAddress}) has no deployed code yet.`,
      );
    }
  } else {
    console.log(
      '[preflight] FIREWALL_SPONSOR_ADDRESS is not set yet; skipped FirewallSponsor preflight.',
    );
  }

  return results;
}

export async function runVerify(opts: VerifyCliOptions): Promise<void> {
  const config = await loadConfig();
  const rpc = createAtlanticRpc(config);

  console.log('================================================================');
  console.log(
    ` FirewallSponsor Boundary Verifier | mode=${opts.mode} | ${opts.broadcast ? 'LIVE BROADCAST' : 'DRY-RUN PREVIEW (no txs sent)'}`,
  );
  console.log(` RPC=${config.rpcUrl} (chainId=${config.network.chainId})`);
  console.log('================================================================');

  try {
    if (opts.mode === 'preflight' || opts.mode === 'all') {
      await runPreflightChecks(rpc, config);
    }

    if (opts.mode === 'baseline' || opts.mode === 'all') {
      await runBaselineSuite(rpc, config, opts);
    }

    if (opts.mode === 'firewall' || opts.mode === 'all') {
      await runFirewallSuite(rpc, config, opts);
    }

    if (opts.writeProof) {
      writeProofArtifacts(config);
    }

    console.log(`\n[verify] Done. Total RPC calls in this run: ${rpc.getCallCount()}.`);
  } finally {
    rpc.destroy();
  }
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  const opts = parseCliArgs(process.argv.slice(2));
  runVerify(opts).catch((err: unknown) => {
    const clean = redactError(err);
    console.error(`[verify] Fatal error (${clean.code}): ${clean.message}`);
    process.exit(1);
  });
}

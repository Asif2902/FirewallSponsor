import { Interface, getAddress, id as keccak256Id, toBeHex } from 'ethers';

// ============================================================================
// Sponsor Event Signatures & Interfaces
// ============================================================================

export const SPONSORED_EVENT_SIGNATURE =
  'Sponsored(address,uint64,bytes32,uint256,bytes32)';
export const QUOTA_RESERVED_EVENT_SIGNATURE =
  'QuotaReserved(address,uint64,uint256,uint256)';

export const SPONSORED_TOPIC0 = keccak256Id(SPONSORED_EVENT_SIGNATURE);
export const QUOTA_RESERVED_TOPIC0 = keccak256Id(QUOTA_RESERVED_EVENT_SIGNATURE);

export const SPONSOR_LOG_INTERFACE = new Interface([
  'event Sponsored(address indexed sender, uint64 indexed nonce, bytes32 indexed ruleKey, uint256 reserveWei, bytes32 voucherId)',
  'event QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei)',
]);

const SNAPSHOT_VIEW_INTERFACE = new Interface([
  'function remainingBudgetWei(address account) view returns (uint256)',
  'function remainingQuotaWei(address account) view returns (uint256)',
  'function voucherSpent(address sender, bytes32 voucherId) view returns (uint256)',
  'function vaultStatus() view returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)',
  'function lockedBalanceOf(address sponsor) view returns (uint256)',
  'function maxGasPriceOf(address sponsor) view returns (uint256)',
  'function withdrawalOf(address sponsor) view returns (uint256 amount, uint256 readyBlock)',
]);

// ============================================================================
// Types (SPEC_FREEZE.md Section 6)
// ============================================================================

export type EvidenceClassification =
  | 'DECLINED'
  | 'APPROVED_SUCCESS'
  | 'APPROVED_REVERTED'
  | 'REJECTED_BEFORE_INCLUSION'
  | 'SELF_PAID_STANDARD_TX'
  | 'DRY_RUN_PREVIEW'
  | 'INCONCLUSIVE_TIMEOUT';

export type FeeBearer = 'sender' | 'sponsor' | 'unknown';

export interface RawReceiptLog {
  address: string;
  topics: readonly string[];
  data: string;
  logIndex?: number | string;
  transactionIndex?: number | string;
  blockNumber?: number | string;
}

export interface RawRpcReceipt {
  transactionHash?: string;
  blockNumber?: string | number | null;
  type?: string | number | null;
  status?: string | number | null;
  from?: string | null;
  to?: string | null;
  gasUsed?: string | number | null;
  effectiveGasPrice?: string | number | null;
  payer?: string | null;
  logs?: RawReceiptLog[];
}

export interface RawRpcTransaction {
  hash?: string;
  blockNumber?: string | number | null;
  type?: string | number | null;
  from?: string | null;
  to?: string | null;
  nonce?: string | number | null;
  gas?: string | number | null;
  gasPrice?: string | number | null;
  maxFeePerGas?: string | number | null;
  maxPriorityFeePerGas?: string | number | null;
  value?: string | number | null;
  input?: string | null;
  payer?: string | null;
}

export interface DecodedFirewallSponsoredLog {
  kind: 'Sponsored';
  address: string;
  topic0: string;
  logIndex?: number;
  sender: string;
  nonce: string;
  ruleKey: string;
  reserveWei: string;
  voucherId: string;
}

export interface DecodedChallengeQuotaReservedLog {
  kind: 'QuotaReserved';
  address: string;
  topic0: string;
  logIndex?: number;
  sender: string;
  nonce: string;
  reservedWei: string;
  remainingWei: string;
}

export type DecodedSponsorLog =
  | DecodedFirewallSponsoredLog
  | DecodedChallengeQuotaReservedLog;

export interface VaultStatusSnapshot {
  lockedWei: string;
  maxGasPriceWei: string;
  pendingExitWei: string;
  exitReadyBlock: string;
}

export interface AccountSponsorSnapshot {
  blockNumber: number;
  sender: string;
  sponsor: string;
  senderBalanceWei: bigint;
  latestNonce: number;
  pendingNonce: number;
  sponsorBudgetWei: bigint | null;
  voucherId?: string;
  voucherSpentWei?: bigint | null;
  vaultStatus: VaultStatusSnapshot | null;
}

export interface EvidenceDecision {
  reason: string;
  reasonCode: number | null;
  failedArgIndex: number | null;
  source: string;
}

export interface EvidenceBalanceWindow {
  before: string;
  after: string;
  delta: string;
  blocks: [number, number];
}

export interface EvidenceBudgetWindow {
  account: string;
  before: string | null;
  after: string | null;
  blocks: [number, number];
}

export interface EvidenceRecord {
  case: string;
  family: string;
  sponsor: string;
  sender: string;
  txHash: string | null;
  blockNumber: number | null;
  type: string;
  status: string | null;
  gasLimit: string;
  gasUsed: string | null;
  effectiveGasPrice: string | null;
  actualGasFeeWei: string | null;
  decision: EvidenceDecision;
  senderBalance: EvidenceBalanceWindow;
  sponsorBudget: EvidenceBudgetWindow;
  sponsoredLog: DecodedSponsorLog | null;
  feeBearer: FeeBearer;
  classification: EvidenceClassification;
  explorer: string | null;
  notes?: string[];
  error?: string;
}

export interface ClassifyReceiptInput {
  txType: string | number;
  status: string | number | boolean | null | undefined;
  gasUsed: bigint | string | number;
  effectiveGasPrice: bigint | string | number;
  senderBalanceBeforeWei: bigint | string;
  senderBalanceAfterWei: bigint | string;
  logs?: readonly RawReceiptLog[];
  decodedSponsorLogs?: readonly DecodedSponsorLog[];
  sponsorAddress?: string;
  txValueWei?: bigint | string;
  /** Optional receipt.payer reported by node — explicitly NEVER trusted for fee attribution. */
  receiptPayer?: string | null;
  /** Set when the RPC node rejected the tx before inclusion. */
  preInclusionError?: string;
  /** Set when waiting for a receipt timed out. */
  timedOut?: boolean;
}

export interface ReceiptClassification {
  classification: EvidenceClassification;
  feeBearer: FeeBearer;
  isSponsoredType53: boolean;
  txTypeHex: string;
  statusHex: '0x1' | '0x0' | null;
  gasUsed: bigint;
  effectiveGasPrice: bigint;
  actualGasFeeWei: bigint;
  senderDeltaWei: bigint;
  sponsoredLog: DecodedSponsorLog | null;
  allSponsorLogs: DecodedSponsorLog[];
  receiptPayerIgnored: string | null;
  evidenceBasis: string;
  warnings: string[];
}

/** Structural RPC interface compatible with AtlanticRpc, ethers JsonRpcProvider, or raw JSON-RPC senders. */
export interface ForensicsRpcLike {
  call?: (method: string, params?: unknown[]) => Promise<unknown>;
  send?: (method: string, params: unknown[]) => Promise<unknown>;
  rpcCall?: (method: string, params?: unknown[]) => Promise<unknown>;
  request?: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
  provider?: {
    send: (method: string, params: unknown[]) => Promise<unknown>;
  };
}

export interface ForensicsConfigLike {
  network?: {
    explorerUrl?: string;
  };
  contracts?: {
    sponsorRegistry?: string;
  };
  gas?: {
    receiptTimeoutSeconds?: number;
  };
}

export interface CaptureSnapshotOptions {
  sender: string;
  sponsor: string;
  blockNumber?: number;
  voucherId?: string;
  includeVaultStatus?: boolean;
  sponsorRegistry?: string;
}

export interface InspectForensicsOptions {
  sponsor: string;
  sender?: string;
  voucherId?: string;
  beforeSnapshot?: AccountSponsorSnapshot;
  afterSnapshot?: AccountSponsorSnapshot;
  waitForReceipt?: boolean;
  timeoutSeconds?: number;
  pollIntervalMs?: number;
}

export interface ForensicsInspectionResult {
  txHash: string;
  receipt: RawRpcReceipt | null;
  tx: RawRpcTransaction | null;
  blockNumber: number | null;
  sender: string;
  sponsor: string;
  gasLimit: bigint | null;
  balanceBlocks: [number, number];
  budgetBlocks: [number, number];
  senderBalanceBeforeWei: bigint;
  senderBalanceAfterWei: bigint;
  sponsorBudgetBeforeWei: bigint | null;
  sponsorBudgetAfterWei: bigint | null;
  voucherSpentBeforeWei?: bigint | null;
  voucherSpentAfterWei?: bigint | null;
  classification: ReceiptClassification;
  explorer: string;
}

export interface BuildEvidenceRecordInput {
  caseName: string;
  family: string;
  sponsor: string;
  sender: string;
  txHash?: string | null;
  blockNumber?: number | null;
  txType: string;
  status?: string | null;
  gasLimit: bigint | string;
  gasUsed?: bigint | string | null;
  effectiveGasPrice?: bigint | string | null;
  actualGasFeeWei?: bigint | string | null;
  decision: EvidenceDecision;
  senderBalanceBeforeWei: bigint | string;
  senderBalanceAfterWei: bigint | string;
  senderBalanceBlocks: [number, number];
  sponsorBudgetAccount?: string;
  sponsorBudgetBeforeWei: bigint | string | null;
  sponsorBudgetAfterWei: bigint | string | null;
  sponsorBudgetBlocks: [number, number];
  sponsoredLog: DecodedSponsorLog | null;
  feeBearer: FeeBearer;
  classification: EvidenceClassification;
  explorerBaseUrl?: string;
  notes?: string[];
  error?: string;
}

// ============================================================================
// Low-level Helpers
// ============================================================================

async function rpcSend<T = unknown>(
  rpc: ForensicsRpcLike,
  method: string,
  params: unknown[] = [],
): Promise<T> {
  if (typeof rpc.call === 'function') {
    return (await rpc.call(method, params)) as T;
  }
  if (typeof rpc.send === 'function') {
    return (await rpc.send(method, params)) as T;
  }
  if (rpc.provider && typeof rpc.provider.send === 'function') {
    return (await rpc.provider.send(method, params)) as T;
  }
  if (typeof rpc.rpcCall === 'function') {
    return (await rpc.rpcCall(method, params)) as T;
  }
  if (typeof rpc.request === 'function') {
    return (await rpc.request({ method, params })) as T;
  }
  throw new Error(
    'Forensics RPC client does not expose call, send, provider.send, rpcCall, or request',
  );
}

function safeChecksumAddress(addr: string): string {
  try {
    return getAddress(addr);
  } catch {
    return addr;
  }
}

export function parseBigIntLike(value: bigint | string | number | null | undefined): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Invalid numeric bigint value: ${value}`);
    }
    return BigInt(Math.trunc(value));
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return 0n;
    return BigInt(trimmed);
  }
  return 0n;
}

export function parseOptionalNumber(value: string | number | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = Number(BigInt(trimmed));
  return Number.isFinite(parsed) ? parsed : null;
}

export function normalizeTxTypeHex(txType: string | number): string {
  if (typeof txType === 'number') {
    const hex = txType.toString(16);
    return `0x${hex.length % 2 === 1 ? `0${hex}` : hex}`;
  }
  const trimmed = txType.trim().toLowerCase();
  if (!trimmed) return '0x00';
  const num = Number(BigInt(trimmed));
  const hex = num.toString(16);
  return `0x${hex.length % 2 === 1 ? `0${hex}` : hex}`;
}

export function isType53Tx(txType: string | number): boolean {
  if (typeof txType === 'number') return txType === 0x53;
  const trimmed = txType.trim().toLowerCase();
  if (!trimmed) return false;
  try {
    return BigInt(trimmed) === 0x53n;
  } catch {
    return trimmed === '0x53';
  }
}

export function normalizeReceiptStatus(
  status: string | number | boolean | null | undefined,
): 1 | 0 | null {
  if (status === null || status === undefined) return null;
  if (typeof status === 'boolean') return status ? 1 : 0;
  if (typeof status === 'number') return status === 1 ? 1 : status === 0 ? 0 : null;
  const trimmed = status.trim().toLowerCase();
  if (trimmed === '0x1' || trimmed === '0x01' || trimmed === '1' || trimmed === 'true') return 1;
  if (trimmed === '0x0' || trimmed === '0x00' || trimmed === '0' || trimmed === 'false') return 0;
  return null;
}

function buildExplorerTxUrl(baseUrl: string | undefined, txHash: string | null): string | null {
  if (!txHash) return null;
  const cleanBase = (baseUrl ?? 'https://atlantic.pharosscan.xyz').replace(/\/+$/, '');
  return `${cleanBase}/tx/${txHash}`;
}

// ============================================================================
// 1. Sponsor Log Decoding (topic0-based)
// ============================================================================

/**
 * Decodes Pharos sponsor approval events (`FirewallSponsor.Sponsored` and
 * `ChallengeSponsor.QuotaReserved`) strictly by topic0.
 */
export function decodeSponsorLogs(
  logs: readonly RawReceiptLog[],
  sponsorAddress?: string,
): DecodedSponsorLog[] {
  const filterAddr = sponsorAddress ? sponsorAddress.toLowerCase() : null;
  const decoded: DecodedSponsorLog[] = [];

  for (const log of logs) {
    if (!log.topics || log.topics.length === 0) continue;
    const topic0 = (log.topics[0] ?? '').toLowerCase();
    if (
      topic0 !== SPONSORED_TOPIC0.toLowerCase() &&
      topic0 !== QUOTA_RESERVED_TOPIC0.toLowerCase()
    ) {
      continue;
    }

    if (filterAddr && log.address.toLowerCase() !== filterAddr) {
      continue;
    }

    let parsed;
    try {
      parsed = SPONSOR_LOG_INTERFACE.parseLog({
        topics: [...log.topics],
        data: log.data,
      });
    } catch {
      continue;
    }

    if (!parsed) continue;
    const logIndex = parseOptionalNumber(log.logIndex) ?? undefined;
    const emitter = safeChecksumAddress(log.address);

    if (parsed.name === 'Sponsored') {
      decoded.push({
        kind: 'Sponsored',
        address: emitter,
        topic0: SPONSORED_TOPIC0,
        ...(logIndex !== undefined ? { logIndex } : {}),
        sender: safeChecksumAddress(String(parsed.args[0])),
        nonce: BigInt(parsed.args[1]).toString(),
        ruleKey: String(parsed.args[2]),
        reserveWei: BigInt(parsed.args[3]).toString(),
        voucherId: String(parsed.args[4]),
      });
    } else if (parsed.name === 'QuotaReserved') {
      decoded.push({
        kind: 'QuotaReserved',
        address: emitter,
        topic0: QUOTA_RESERVED_TOPIC0,
        ...(logIndex !== undefined ? { logIndex } : {}),
        sender: safeChecksumAddress(String(parsed.args[0])),
        nonce: BigInt(parsed.args[1]).toString(),
        reservedWei: BigInt(parsed.args[2]).toString(),
        remainingWei: BigInt(parsed.args[3]).toString(),
      });
    }
  }

  return decoded;
}

// ============================================================================
// 2. Pure Receipt & Balance-Delta Classification (RPC-free, deterministic)
// ============================================================================

/**
 * Classifies a Pharos transaction strictly from on-chain facts:
 *   - transaction type (0x53 vs standard),
 *   - receipt status (0x1 vs 0x0),
 *   - sender balance delta (after - before),
 *   - actual gas fee (gasUsed * effectiveGasPrice),
 *   - decoded sponsor approval logs (Sponsored / QuotaReserved).
 *
 * Explicitly NEVER trusts `receipt.payer` or shared vault balance alone.
 */
export function classifyReceipt(input: ClassifyReceiptInput): ReceiptClassification {
  const txTypeHex = normalizeTxTypeHex(input.txType);
  const isSponsoredType53 = isType53Tx(input.txType);
  const receiptPayerIgnored = input.receiptPayer ? safeChecksumAddress(input.receiptPayer) : null;
  const warnings: string[] = [];

  const allSponsorLogs =
    input.decodedSponsorLogs !== undefined
      ? [...input.decodedSponsorLogs]
      : input.logs !== undefined
        ? decodeSponsorLogs(input.logs, input.sponsorAddress)
        : [];
  const primarySponsorLog = allSponsorLogs[0] ?? null;

  const gasUsed = parseBigIntLike(input.gasUsed);
  const effectiveGasPrice = parseBigIntLike(input.effectiveGasPrice);
  const actualGasFeeWei = gasUsed * effectiveGasPrice;

  const beforeWei = parseBigIntLike(input.senderBalanceBeforeWei);
  const afterWei = parseBigIntLike(input.senderBalanceAfterWei);
  const senderDeltaWei = afterWei - beforeWei;
  const txValueWei = parseBigIntLike(input.txValueWei ?? 0n);

  // Pre-inclusion RPC rejection
  if (input.preInclusionError) {
    return {
      classification: 'REJECTED_BEFORE_INCLUSION',
      feeBearer: 'unknown',
      isSponsoredType53,
      txTypeHex,
      statusHex: null,
      gasUsed: 0n,
      effectiveGasPrice: 0n,
      actualGasFeeWei: 0n,
      senderDeltaWei,
      sponsoredLog: null,
      allSponsorLogs: [],
      receiptPayerIgnored,
      evidenceBasis: `Transaction rejected before inclusion: ${input.preInclusionError}`,
      warnings,
    };
  }

  // Receipt timeout
  if (input.timedOut) {
    return {
      classification: 'INCONCLUSIVE_TIMEOUT',
      feeBearer: 'unknown',
      isSponsoredType53,
      txTypeHex,
      statusHex: null,
      gasUsed: 0n,
      effectiveGasPrice: 0n,
      actualGasFeeWei: 0n,
      senderDeltaWei,
      sponsoredLog: null,
      allSponsorLogs: [],
      receiptPayerIgnored,
      evidenceBasis: 'Timed out waiting for transaction receipt',
      warnings,
    };
  }

  const normalizedStatus = normalizeReceiptStatus(input.status);
  const statusHex: '0x1' | '0x0' | null =
    normalizedStatus === 1 ? '0x1' : normalizedStatus === 0 ? '0x0' : null;

  // Non-0x53 standard transaction -> always self-paid by sender
  if (!isSponsoredType53) {
    const expectedDelta =
      normalizedStatus === 1 ? -(actualGasFeeWei + txValueWei) : -actualGasFeeWei;
    if (senderDeltaWei !== expectedDelta) {
      warnings.push(
        `Standard tx sender delta (${senderDeltaWei.toString()}) differs from expected (${expectedDelta.toString()}); concurrent block activity may be present.`,
      );
    }
    return {
      classification: 'SELF_PAID_STANDARD_TX',
      feeBearer: 'sender',
      isSponsoredType53: false,
      txTypeHex,
      statusHex,
      gasUsed,
      effectiveGasPrice,
      actualGasFeeWei,
      senderDeltaWei,
      sponsoredLog: primarySponsorLog,
      allSponsorLogs,
      receiptPayerIgnored,
      evidenceBasis: `Non-0x53 transaction (type=${txTypeHex}, status=${statusHex ?? 'null'}) is self-paid by sender`,
      warnings,
    };
  }

  // 0x53 + status === 1
  if (normalizedStatus === 1) {
    const expectedSponsorPaidDelta = -txValueWei;
    if (senderDeltaWei === expectedSponsorPaidDelta) {
      if (!primarySponsorLog) {
        warnings.push(
          '0x53 transaction succeeded with zero sender gas cost, but no Sponsored/QuotaReserved log was found.',
        );
      }
      return {
        classification: 'APPROVED_SUCCESS',
        feeBearer: 'sponsor',
        isSponsoredType53: true,
        txTypeHex,
        statusHex: '0x1',
        gasUsed,
        effectiveGasPrice,
        actualGasFeeWei,
        senderDeltaWei,
        sponsoredLog: primarySponsorLog,
        allSponsorLogs,
        receiptPayerIgnored,
        evidenceBasis:
          `0x53 tx succeeded (status=0x1) with sender gas delta=${senderDeltaWei.toString()} wei` +
          (primarySponsorLog ? ` and ${primarySponsorLog.kind} log present` : ''),
        warnings,
      };
    }

    if (senderDeltaWei === -(actualGasFeeWei + txValueWei) && actualGasFeeWei > 0n) {
      warnings.push(
        'Unexpected: 0x53 tx had status=0x1 yet sender balance dropped by actualGasFeeWei.',
      );
      return {
        classification: 'APPROVED_SUCCESS',
        feeBearer: 'sender',
        isSponsoredType53: true,
        txTypeHex,
        statusHex: '0x1',
        gasUsed,
        effectiveGasPrice,
        actualGasFeeWei,
        senderDeltaWei,
        sponsoredLog: primarySponsorLog,
        allSponsorLogs,
        receiptPayerIgnored,
        evidenceBasis:
          `0x53 tx succeeded (status=0x1) but sender balance dropped by actualGasFeeWei (${actualGasFeeWei.toString()})`,
        warnings,
      };
    }

    warnings.push(
      `0x53 tx succeeded (status=0x1) with non-standard sender delta (${senderDeltaWei.toString()} wei); possible concurrent transfer in same block.`,
    );
    return {
      classification: 'APPROVED_SUCCESS',
      feeBearer: primarySponsorLog ? 'sponsor' : 'unknown',
      isSponsoredType53: true,
      txTypeHex,
      statusHex: '0x1',
      gasUsed,
      effectiveGasPrice,
      actualGasFeeWei,
      senderDeltaWei,
      sponsoredLog: primarySponsorLog,
      allSponsorLogs,
      receiptPayerIgnored,
      evidenceBasis:
        `0x53 tx succeeded (status=0x1); sender delta=${senderDeltaWei.toString()} wei` +
        (primarySponsorLog ? `, ${primarySponsorLog.kind} log present` : ', no approval log'),
      warnings,
    };
  }

  // 0x53 + status === 0
  if (normalizedStatus === 0) {
    // Approved by willPay, then target call reverted (approval log persists, sender pays 0 gas)
    if (primarySponsorLog !== null && senderDeltaWei === 0n) {
      return {
        classification: 'APPROVED_REVERTED',
        feeBearer: 'sponsor',
        isSponsoredType53: true,
        txTypeHex,
        statusHex: '0x0',
        gasUsed,
        effectiveGasPrice,
        actualGasFeeWei,
        senderDeltaWei,
        sponsoredLog: primarySponsorLog,
        allSponsorLogs,
        receiptPayerIgnored,
        evidenceBasis: `0x53 tx reverted (status=0x0) with ${primarySponsorLog.kind} approval log persisted and senderDelta=0 wei -> sponsor paid gas`,
        warnings,
      };
    }

    // Declined by willPay (willPay frame rolled back -> no approval log, sender pays actualGasFeeWei)
    if (primarySponsorLog === null && senderDeltaWei === -actualGasFeeWei) {
      if (receiptPayerIgnored) {
        warnings.push(
          `Receipt metadata listed payer=${receiptPayerIgnored}, ignored because no approval log exists and sender paid exact gas fee (${actualGasFeeWei.toString()} wei).`,
        );
      }
      return {
        classification: 'DECLINED',
        feeBearer: 'sender',
        isSponsoredType53: true,
        txTypeHex,
        statusHex: '0x0',
        gasUsed,
        effectiveGasPrice,
        actualGasFeeWei,
        senderDeltaWei,
        sponsoredLog: null,
        allSponsorLogs: [],
        receiptPayerIgnored,
        evidenceBasis: `0x53 tx failed (status=0x0) with NO sponsor approval log and senderDelta=${senderDeltaWei.toString()} === -actualGasFeeWei (${(-actualGasFeeWei).toString()}) -> sender paid gas`,
        warnings,
      };
    }

    // Edge case: approval log persisted (only possible if willPay returned true) despite concurrent balance noise
    if (primarySponsorLog !== null) {
      warnings.push(
        `${primarySponsorLog.kind} approval log persisted on reverted 0x53 tx, but senderDelta=${senderDeltaWei.toString()} (expected 0).`,
      );
      return {
        classification: 'APPROVED_REVERTED',
        feeBearer: senderDeltaWei === -actualGasFeeWei && actualGasFeeWei > 0n ? 'unknown' : 'sponsor',
        isSponsoredType53: true,
        txTypeHex,
        statusHex: '0x0',
        gasUsed,
        effectiveGasPrice,
        actualGasFeeWei,
        senderDeltaWei,
        sponsoredLog: primarySponsorLog,
        allSponsorLogs,
        receiptPayerIgnored,
        evidenceBasis: `0x53 tx reverted (status=0x0) with ${primarySponsorLog.kind} log present; senderDelta=${senderDeltaWei.toString()}`,
        warnings,
      };
    }

    // Edge case: no approval log and senderDelta != -actualGasFeeWei
    warnings.push(
      `0x53 tx failed (status=0x0) with no sponsor approval log, but senderDelta=${senderDeltaWei.toString()} differs from -actualGasFeeWei=${(-actualGasFeeWei).toString()}.`,
    );
    const feeBearer: FeeBearer =
      senderDeltaWei === 0n && actualGasFeeWei > 0n ? 'unknown' : 'sender';
    return {
      classification: 'DECLINED',
      feeBearer,
      isSponsoredType53: true,
      txTypeHex,
      statusHex: '0x0',
      gasUsed,
      effectiveGasPrice,
      actualGasFeeWei,
      senderDeltaWei,
      sponsoredLog: null,
      allSponsorLogs: [],
      receiptPayerIgnored,
      evidenceBasis: `0x53 tx failed (status=0x0) with no sponsor approval log (senderDelta=${senderDeltaWei.toString()}, actualGasFeeWei=${actualGasFeeWei.toString()})`,
      warnings,
    };
  }

  // Fallback if status was missing/null
  warnings.push('Receipt status was missing or unrecognizable.');
  return {
    classification: 'INCONCLUSIVE_TIMEOUT',
    feeBearer: 'unknown',
    isSponsoredType53,
    txTypeHex,
    statusHex: null,
    gasUsed,
    effectiveGasPrice,
    actualGasFeeWei,
    senderDeltaWei,
    sponsoredLog: primarySponsorLog,
    allSponsorLogs,
    receiptPayerIgnored,
    evidenceBasis: 'Receipt status was null or invalid',
    warnings,
  };
}

// ============================================================================
// 3. Account & Sponsor Snapshots (Block-pinned)
// ============================================================================

async function ethCallDecode<T>(
  rpc: ForensicsRpcLike,
  to: string,
  fnName: string,
  args: unknown[],
  blockTagHex: string,
): Promise<T | null> {
  try {
    const data = SNAPSHOT_VIEW_INTERFACE.encodeFunctionData(fnName, args);
    const raw = await rpcSend<string>(rpc, 'eth_call', [{ to, data }, blockTagHex]);
    if (!raw || raw === '0x') return null;
    const decoded = SNAPSHOT_VIEW_INTERFACE.decodeFunctionResult(fnName, raw);
    return decoded as unknown as T;
  } catch {
    return null;
  }
}

async function querySponsorBudgetAtBlock(
  rpc: ForensicsRpcLike,
  sponsor: string,
  sender: string,
  blockTagHex: string,
): Promise<bigint | null> {
  const res = await ethCallDecode<[bigint]>(
    rpc,
    sponsor,
    'remainingBudgetWei',
    [sender],
    blockTagHex,
  );
  if (res && res[0] !== undefined) return BigInt(res[0]);

  const fallback = await ethCallDecode<[bigint]>(
    rpc,
    sponsor,
    'remainingQuotaWei',
    [sender],
    blockTagHex,
  );
  if (fallback && fallback[0] !== undefined) return BigInt(fallback[0]);

  return null;
}

async function queryVoucherSpentAtBlock(
  rpc: ForensicsRpcLike,
  sponsor: string,
  sender: string,
  voucherId: string,
  blockTagHex: string,
): Promise<bigint | null> {
  const res = await ethCallDecode<[bigint]>(
    rpc,
    sponsor,
    'voucherSpent',
    [sender, voucherId],
    blockTagHex,
  );
  if (res && res[0] !== undefined) return BigInt(res[0]);
  return null;
}

async function queryVaultStatusAtBlock(
  rpc: ForensicsRpcLike,
  sponsor: string,
  blockTagHex: string,
  sponsorRegistry?: string,
): Promise<VaultStatusSnapshot | null> {
  const direct = await ethCallDecode<[bigint, bigint, bigint, bigint]>(
    rpc,
    sponsor,
    'vaultStatus',
    [],
    blockTagHex,
  );
  if (direct) {
    return {
      lockedWei: BigInt(direct[0]).toString(),
      maxGasPriceWei: BigInt(direct[1]).toString(),
      pendingExitWei: BigInt(direct[2]).toString(),
      exitReadyBlock: BigInt(direct[3]).toString(),
    };
  }

  if (sponsorRegistry) {
    const [locked, maxGas, withdrawal] = await Promise.all([
      ethCallDecode<[bigint]>(rpc, sponsorRegistry, 'lockedBalanceOf', [sponsor], blockTagHex),
      ethCallDecode<[bigint]>(rpc, sponsorRegistry, 'maxGasPriceOf', [sponsor], blockTagHex),
      ethCallDecode<[bigint, bigint]>(rpc, sponsorRegistry, 'withdrawalOf', [sponsor], blockTagHex),
    ]);
    if (locked && maxGas && withdrawal) {
      return {
        lockedWei: BigInt(locked[0]).toString(),
        maxGasPriceWei: BigInt(maxGas[0]).toString(),
        pendingExitWei: BigInt(withdrawal[0]).toString(),
        exitReadyBlock: BigInt(withdrawal[1]).toString(),
      };
    }
  }

  return null;
}

/**
 * Captures a block-pinned snapshot of sender balance, latest/pending nonces,
 * sponsor remaining budget for sender, optional voucherSpent, and vault status.
 */
export async function captureSnapshot(
  rpc: ForensicsRpcLike,
  options: CaptureSnapshotOptions,
): Promise<AccountSponsorSnapshot> {
  const sender = safeChecksumAddress(options.sender);
  const sponsor = safeChecksumAddress(options.sponsor);

  const blockNumber =
    options.blockNumber !== undefined
      ? options.blockNumber
      : Number(BigInt(await rpcSend<string>(rpc, 'eth_blockNumber', [])));
  const blockTagHex = toBeHex(blockNumber);

  const [balHex, latestNonceHex, pendingNonceHex, sponsorBudgetWei, voucherSpentWei, vaultStatus] =
    await Promise.all([
      rpcSend<string>(rpc, 'eth_getBalance', [sender, blockTagHex]),
      rpcSend<string>(rpc, 'eth_getTransactionCount', [sender, blockTagHex]),
      rpcSend<string>(rpc, 'eth_getTransactionCount', [sender, 'pending']),
      querySponsorBudgetAtBlock(rpc, sponsor, sender, blockTagHex),
      options.voucherId
        ? queryVoucherSpentAtBlock(rpc, sponsor, sender, options.voucherId, blockTagHex)
        : Promise.resolve(undefined),
      options.includeVaultStatus !== false
        ? queryVaultStatusAtBlock(rpc, sponsor, blockTagHex, options.sponsorRegistry)
        : Promise.resolve(null),
    ]);

  return {
    blockNumber,
    sender,
    sponsor,
    senderBalanceWei: BigInt(balHex),
    latestNonce: Number(BigInt(latestNonceHex)),
    pendingNonce: Number(BigInt(pendingNonceHex)),
    sponsorBudgetWei,
    ...(options.voucherId !== undefined ? { voucherId: options.voucherId } : {}),
    ...(voucherSpentWei !== undefined ? { voucherSpentWei } : {}),
    vaultStatus,
  };
}

// ============================================================================
// 4. Async Transaction Forensics Inspector (Raw JSON-RPC safe for 0x53)
// ============================================================================

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForRawReceipt(
  rpc: ForensicsRpcLike,
  txHash: string,
  timeoutSeconds: number,
  pollIntervalMs: number,
): Promise<RawRpcReceipt | null> {
  const deadline = Date.now() + timeoutSeconds * 1000;
  while (Date.now() <= deadline) {
    const receipt = await rpcSend<RawRpcReceipt | null>(rpc, 'eth_getTransactionReceipt', [txHash]);
    if (receipt && receipt.blockNumber !== null && receipt.blockNumber !== undefined) {
      return receipt;
    }
    if (Date.now() >= deadline) break;
    await sleep(pollIntervalMs);
  }
  return null;
}

/**
 * Inspects a mined (or pending) Pharos transaction via raw JSON-RPC (safe for 0x53 envelopes),
 * gathers exact block-boundary balance/budget deltas (falling back to pre/post snapshots if
 * historical state is unavailable), decodes sponsor logs, and classifies fee attribution.
 */
export async function inspectTransactionForensics(
  rpc: ForensicsRpcLike,
  config: ForensicsConfigLike,
  txHash: string,
  options: InspectForensicsOptions,
): Promise<ForensicsInspectionResult> {
  const sponsor = safeChecksumAddress(options.sponsor);
  const timeoutSeconds =
    options.timeoutSeconds ?? config.gas?.receiptTimeoutSeconds ?? 90;
  const pollIntervalMs = options.pollIntervalMs ?? 2000;
  const explorer =
    buildExplorerTxUrl(config.network?.explorerUrl, txHash) ??
    `https://atlantic.pharosscan.xyz/tx/${txHash}`;

  const receipt = options.waitForReceipt
    ? await waitForRawReceipt(rpc, txHash, timeoutSeconds, pollIntervalMs)
    : await rpcSend<RawRpcReceipt | null>(rpc, 'eth_getTransactionReceipt', [txHash]);

  const tx = await rpcSend<RawRpcTransaction | null>(rpc, 'eth_getTransactionByHash', [txHash]);

  const senderRaw =
    options.sender ?? receipt?.from ?? tx?.from ?? options.beforeSnapshot?.sender;
  if (!senderRaw) {
    throw new Error(`Unable to determine sender address for tx ${txHash}`);
  }
  const sender = safeChecksumAddress(senderRaw);

  // Timeout / not found case
  if (!receipt || receipt.blockNumber === null || receipt.blockNumber === undefined) {
    const beforeBal = options.beforeSnapshot?.senderBalanceWei ?? 0n;
    const afterBal = options.afterSnapshot?.senderBalanceWei ?? beforeBal;
    const beforeBlock = options.beforeSnapshot?.blockNumber ?? 0;
    const afterBlock = options.afterSnapshot?.blockNumber ?? beforeBlock;

    const classification = classifyReceipt({
      txType: tx?.type ?? '0x53',
      status: null,
      gasUsed: 0n,
      effectiveGasPrice: 0n,
      senderBalanceBeforeWei: beforeBal,
      senderBalanceAfterWei: afterBal,
      sponsorAddress: sponsor,
      timedOut: true,
    });

    return {
      txHash,
      receipt: null,
      tx,
      blockNumber: null,
      sender,
      sponsor,
      gasLimit: tx?.gas !== undefined && tx.gas !== null ? parseBigIntLike(tx.gas) : null,
      balanceBlocks: [beforeBlock, afterBlock],
      budgetBlocks: [beforeBlock, afterBlock],
      senderBalanceBeforeWei: beforeBal,
      senderBalanceAfterWei: afterBal,
      sponsorBudgetBeforeWei: options.beforeSnapshot?.sponsorBudgetWei ?? null,
      sponsorBudgetAfterWei: options.afterSnapshot?.sponsorBudgetWei ?? null,
      classification,
      explorer,
    };
  }

  const blockNumber = parseOptionalNumber(receipt.blockNumber);
  if (blockNumber === null) {
    throw new Error(`Invalid receipt blockNumber for tx ${txHash}`);
  }

  // Prefer exact single-block boundary [blockNumber - 1, blockNumber] via archive/historical RPC;
  // fall back to pre/post snapshots if historical state query is unsupported.
  let senderBalanceBeforeWei: bigint;
  let senderBalanceAfterWei: bigint;
  let balanceBlocks: [number, number];

  let sponsorBudgetBeforeWei: bigint | null = options.beforeSnapshot?.sponsorBudgetWei ?? null;
  let sponsorBudgetAfterWei: bigint | null = options.afterSnapshot?.sponsorBudgetWei ?? null;
  let budgetBlocks: [number, number] = [
    options.beforeSnapshot?.blockNumber ?? Math.max(0, blockNumber - 1),
    options.afterSnapshot?.blockNumber ?? blockNumber,
  ];

  let voucherSpentBeforeWei: bigint | null | undefined = options.beforeSnapshot?.voucherSpentWei;
  let voucherSpentAfterWei: bigint | null | undefined = options.afterSnapshot?.voucherSpentWei;

  const prevBlock = Math.max(0, blockNumber - 1);
  const prevHex = toBeHex(prevBlock);
  const currHex = toBeHex(blockNumber);

  try {
    const [balPrevHex, balCurrHex] = await Promise.all([
      rpcSend<string>(rpc, 'eth_getBalance', [sender, prevHex]),
      rpcSend<string>(rpc, 'eth_getBalance', [sender, currHex]),
    ]);
    senderBalanceBeforeWei = BigInt(balPrevHex);
    senderBalanceAfterWei = BigInt(balCurrHex);
    balanceBlocks = [prevBlock, blockNumber];
  } catch {
    if (options.beforeSnapshot && options.afterSnapshot) {
      senderBalanceBeforeWei = options.beforeSnapshot.senderBalanceWei;
      senderBalanceAfterWei = options.afterSnapshot.senderBalanceWei;
      balanceBlocks = [options.beforeSnapshot.blockNumber, options.afterSnapshot.blockNumber];
    } else {
      const latestBalHex = await rpcSend<string>(rpc, 'eth_getBalance', [sender, 'latest']);
      senderBalanceBeforeWei = options.beforeSnapshot?.senderBalanceWei ?? BigInt(latestBalHex);
      senderBalanceAfterWei = BigInt(latestBalHex);
      balanceBlocks = [options.beforeSnapshot?.blockNumber ?? prevBlock, blockNumber];
    }
  }

  const [histBudgetBefore, histBudgetAfter] = await Promise.all([
    querySponsorBudgetAtBlock(rpc, sponsor, sender, prevHex),
    querySponsorBudgetAtBlock(rpc, sponsor, sender, currHex),
  ]);

  if (histBudgetBefore !== null && histBudgetAfter !== null) {
    sponsorBudgetBeforeWei = histBudgetBefore;
    sponsorBudgetAfterWei = histBudgetAfter;
    budgetBlocks = [prevBlock, blockNumber];
  } else if (options.beforeSnapshot && options.afterSnapshot) {
    sponsorBudgetBeforeWei = options.beforeSnapshot.sponsorBudgetWei;
    sponsorBudgetAfterWei = options.afterSnapshot.sponsorBudgetWei;
    budgetBlocks = [options.beforeSnapshot.blockNumber, options.afterSnapshot.blockNumber];
  }

  if (options.voucherId) {
    const [histVBefore, histVAfter] = await Promise.all([
      queryVoucherSpentAtBlock(rpc, sponsor, sender, options.voucherId, prevHex),
      queryVoucherSpentAtBlock(rpc, sponsor, sender, options.voucherId, currHex),
    ]);
    if (histVBefore !== null && histVAfter !== null) {
      voucherSpentBeforeWei = histVBefore;
      voucherSpentAfterWei = histVAfter;
    }
  }

  const txType = receipt.type ?? tx?.type ?? '0x00';
  const gasUsed = parseBigIntLike(receipt.gasUsed ?? 0n);
  const effectiveGasPrice = parseBigIntLike(
    receipt.effectiveGasPrice ?? tx?.gasPrice ?? tx?.maxFeePerGas ?? 0n,
  );
  const txValueWei = parseBigIntLike(tx?.value ?? 0n);

  const classification = classifyReceipt({
    txType,
    status: receipt.status,
    gasUsed,
    effectiveGasPrice,
    senderBalanceBeforeWei,
    senderBalanceAfterWei,
    logs: receipt.logs ?? [],
    sponsorAddress: sponsor,
    txValueWei,
    receiptPayer: receipt.payer ?? tx?.payer ?? null,
  });

  return {
    txHash,
    receipt,
    tx,
    blockNumber,
    sender,
    sponsor,
    gasLimit: tx?.gas !== undefined && tx.gas !== null ? parseBigIntLike(tx.gas) : null,
    balanceBlocks,
    budgetBlocks,
    senderBalanceBeforeWei,
    senderBalanceAfterWei,
    sponsorBudgetBeforeWei,
    sponsorBudgetAfterWei,
    ...(voucherSpentBeforeWei !== undefined ? { voucherSpentBeforeWei } : {}),
    ...(voucherSpentAfterWei !== undefined ? { voucherSpentAfterWei } : {}),
    classification,
    explorer,
  };
}

// ============================================================================
// 5. EvidenceRecord Builder (SPEC_FREEZE.md Section 6)
// ============================================================================

export function buildEvidenceRecord(input: BuildEvidenceRecordInput): EvidenceRecord {
  const beforeWei = parseBigIntLike(input.senderBalanceBeforeWei);
  const afterWei = parseBigIntLike(input.senderBalanceAfterWei);
  const deltaWei = afterWei - beforeWei;

  const txHash = input.txHash ?? null;
  const gasLimitStr =
    typeof input.gasLimit === 'bigint' ? input.gasLimit.toString() : input.gasLimit;
  const gasUsedStr =
    input.gasUsed === null || input.gasUsed === undefined
      ? null
      : typeof input.gasUsed === 'bigint'
        ? input.gasUsed.toString()
        : input.gasUsed;
  const effPriceStr =
    input.effectiveGasPrice === null || input.effectiveGasPrice === undefined
      ? null
      : typeof input.effectiveGasPrice === 'bigint'
        ? input.effectiveGasPrice.toString()
        : input.effectiveGasPrice;
  const feeStr =
    input.actualGasFeeWei === null || input.actualGasFeeWei === undefined
      ? null
      : typeof input.actualGasFeeWei === 'bigint'
        ? input.actualGasFeeWei.toString()
        : input.actualGasFeeWei;

  const budgetBeforeStr =
    input.sponsorBudgetBeforeWei === null
      ? null
      : typeof input.sponsorBudgetBeforeWei === 'bigint'
        ? input.sponsorBudgetBeforeWei.toString()
        : input.sponsorBudgetBeforeWei;
  const budgetAfterStr =
    input.sponsorBudgetAfterWei === null
      ? null
      : typeof input.sponsorBudgetAfterWei === 'bigint'
        ? input.sponsorBudgetAfterWei.toString()
        : input.sponsorBudgetAfterWei;

  const record: EvidenceRecord = {
    case: input.caseName,
    family: input.family,
    sponsor: safeChecksumAddress(input.sponsor),
    sender: safeChecksumAddress(input.sender),
    txHash,
    blockNumber: input.blockNumber ?? null,
    type: normalizeTxTypeHex(input.txType),
    status: input.status ?? null,
    gasLimit: gasLimitStr,
    gasUsed: gasUsedStr,
    effectiveGasPrice: effPriceStr,
    actualGasFeeWei: feeStr,
    decision: {
      reason: input.decision.reason,
      reasonCode: input.decision.reasonCode,
      failedArgIndex: input.decision.failedArgIndex,
      source: input.decision.source,
    },
    senderBalance: {
      before: beforeWei.toString(),
      after: afterWei.toString(),
      delta: deltaWei.toString(),
      blocks: input.senderBalanceBlocks,
    },
    sponsorBudget: {
      account: safeChecksumAddress(input.sponsorBudgetAccount ?? input.sender),
      before: budgetBeforeStr,
      after: budgetAfterStr,
      blocks: input.sponsorBudgetBlocks,
    },
    sponsoredLog: input.sponsoredLog,
    feeBearer: input.feeBearer,
    classification: input.classification,
    explorer: buildExplorerTxUrl(input.explorerBaseUrl, txHash),
  };

  if (input.notes && input.notes.length > 0) {
    record.notes = input.notes;
  }
  if (input.error) {
    record.error = input.error;
  }

  return record;
}

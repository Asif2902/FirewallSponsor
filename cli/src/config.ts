// SPDX-License-Identifier: Apache-2.0
// Configuration, Pharos Atlantic RPC client, secret redaction, and frozen contract ABIs.

import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { ethers } from 'ethers';

export const PROJECT_ROOT: string = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
);

let envLoaded = false;
const loadedSecrets = new Set<string>();

function ensureEnvLoaded(): void {
  if (envLoaded) return;
  envLoaded = true;
  const envPath = path.join(PROJECT_ROOT, '.env');
  if (existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }
}

function registerSecretHex(hexValue: string): void {
  const trimmed = hexValue.trim().toLowerCase();
  if (!trimmed) return;
  const bare = trimmed.startsWith('0x') ? trimmed.slice(2) : trimmed;
  if (/^[0-9a-f]{64}$/.test(bare)) {
    loadedSecrets.add(bare);
    loadedSecrets.add(`0x${bare}`);
  }
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

export interface AtlanticNetworkConfig {
  name: string;
  version: string;
  chainId: number;
  nativeSymbol: string;
  defaultRpcUrl: string;
  explorerUrl: string;
  publicRpcLimits: {
    maxRequestsPer5Min: number;
    maxPendingTxPerAccount: number;
    maxGetLogsBlockRange: number;
  };
}

export interface AtlanticContractsConfig {
  sponsorRegistry: string;
  faucetSponsor: string;
  challengeSponsor: string;
  targetedSponsor: string;
  referenceApp: string;
  racePoolSponsor: string;
  firewallSponsor: string | null;
}

export interface AtlanticPolicyDefaults {
  referenceAppRunSelector: string;
  referenceAppPingSelector: string;
  referenceAppMaxGas: string;
  globalMaxFeeGwei: string;
  vaultMaxGasPriceGwei: string;
  defaultVoucherWindowSize: number;
}

export interface AtlanticGasConfig {
  estimateBufferBps: number;
  fallbackGasLimit: string;
  defaultMaxFeeGwei: string;
  defaultTipGwei: string;
  receiptTimeoutSeconds: number;
}

export interface AtlanticConfig {
  network: AtlanticNetworkConfig;
  contracts: AtlanticContractsConfig;
  policyDefaults: AtlanticPolicyDefaults;
  gas: AtlanticGasConfig;
  rpcUrl: string;
  isDefaultPublicRpc: boolean;
  firewallSponsorAddress: string | null;
}

export interface PendingCapStatus {
  latestNonce: bigint;
  pendingNonce: bigint;
  inFlightCount: bigint;
  nearCap: boolean;
  atCap: boolean;
}

export interface AtlanticRpc {
  provider: ethers.JsonRpcProvider;
  call(method: string, params?: unknown[]): Promise<any>;
  checkPendingCap(address: string): Promise<PendingCapStatus>;
  getCallCount(): number;
  destroy(): void;
}

// ---------------------------------------------------------------------------
// Config & RPC Loader
// ---------------------------------------------------------------------------

interface RawAtlanticJson {
  network: AtlanticNetworkConfig;
  contracts: Omit<AtlanticContractsConfig, 'firewallSponsor'>;
  policyDefaults: AtlanticPolicyDefaults;
  gas: AtlanticGasConfig;
}

function normalizeOptionalAddress(raw: string | undefined, label: string): string | null {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return null;
  try {
    return ethers.getAddress(trimmed);
  } catch {
    throw new Error(`Invalid Ethereum address in ${label}: "${trimmed}"`);
  }
}

function normalizeRequiredAddress(
  override: string | undefined,
  fallback: string,
  label: string,
): string {
  const candidate = (override ?? '').trim() || fallback.trim();
  if (!candidate) return '';
  try {
    return ethers.getAddress(candidate);
  } catch {
    throw new Error(`Invalid Ethereum address in ${label}: "${candidate}"`);
  }
}

export async function loadConfig(): Promise<AtlanticConfig> {
  ensureEnvLoaded();

  const configPath = path.join(PROJECT_ROOT, 'config.atlantic.json');
  const rawJson = await readFile(configPath, 'utf8');
  const base = JSON.parse(rawJson) as RawAtlanticJson;

  const rpcUrl = (process.env.PHAROS_RPC_URL || base.network.defaultRpcUrl).trim();
  const isDefaultPublicRpc = rpcUrl.includes('atlantic.dplabs-internal.com');

  const firewallSponsorAddress = normalizeOptionalAddress(
    process.env.FIREWALL_SPONSOR_ADDRESS,
    'FIREWALL_SPONSOR_ADDRESS',
  );

  const contracts: AtlanticContractsConfig = {
    sponsorRegistry: normalizeRequiredAddress(
      process.env.PHAROS_SPONSOR_REGISTRY,
      base.contracts.sponsorRegistry,
      'PHAROS_SPONSOR_REGISTRY',
    ),
    faucetSponsor: base.contracts.faucetSponsor
      ? ethers.getAddress(base.contracts.faucetSponsor)
      : '',
    challengeSponsor: normalizeRequiredAddress(
      process.env.PHAROS_CHALLENGE_SPONSOR,
      base.contracts.challengeSponsor,
      'PHAROS_CHALLENGE_SPONSOR',
    ),
    targetedSponsor: base.contracts.targetedSponsor
      ? ethers.getAddress(base.contracts.targetedSponsor)
      : '',
    referenceApp: normalizeRequiredAddress(
      process.env.PHAROS_REFERENCE_APP,
      base.contracts.referenceApp,
      'PHAROS_REFERENCE_APP',
    ),
    racePoolSponsor: normalizeRequiredAddress(
      process.env.PHAROS_RACE_POOL_SPONSOR,
      base.contracts.racePoolSponsor,
      'PHAROS_RACE_POOL_SPONSOR',
    ),
    firewallSponsor: firewallSponsorAddress,
  };

  const policyDefaults: AtlanticPolicyDefaults = {
    ...base.policyDefaults,
    globalMaxFeeGwei:
      (process.env.GLOBAL_MAX_FEE_GWEI || '').trim() || base.policyDefaults.globalMaxFeeGwei,
    vaultMaxGasPriceGwei:
      (process.env.VAULT_MAX_GAS_PRICE_GWEI || '').trim() ||
      base.policyDefaults.vaultMaxGasPriceGwei,
  };

  return {
    network: base.network,
    contracts,
    policyDefaults,
    gas: base.gas,
    rpcUrl,
    isDefaultPublicRpc,
    firewallSponsorAddress,
  };
}

export function createAtlanticRpc(config: AtlanticConfig): AtlanticRpc {
  const req = new ethers.FetchRequest(config.rpcUrl);
  req.timeout = 12_000;
  req.setHeader('User-Agent', 'FirewallSponsor-CLI/1.0');

  const expectedChainId = config.network.chainId;
  const provider = new ethers.JsonRpcProvider(req, expectedChainId, {
    staticNetwork: ethers.Network.from(expectedChainId),
    batchMaxCount: 1,
  });

  let networkCheck: Promise<string> | undefined;
  let callCount = 0;

  const call = async (method: string, params: unknown[] = []): Promise<any> => {
    callCount += 1;
    if (config.isDefaultPublicRpc && callCount === 400) {
      console.warn(
        '[RPC Warning] Reached 400 RPC calls on the public Atlantic endpoint (500 req / 5 min limit). ' +
          'Configure PHAROS_RPC_URL to a dedicated ZAN or Alchemy endpoint in .env.',
      );
    }

    networkCheck ??= provider.send('eth_chainId', []).then((actual: string) => {
      if (BigInt(actual) !== BigInt(expectedChainId)) {
        throw new Error(
          `RPC chain ID mismatch: got ${BigInt(actual).toString()}, expected Pharos Atlantic (${expectedChainId}).`,
        );
      }
      return actual;
    });

    const verifiedChainId = await networkCheck;
    if (method === 'eth_chainId') {
      return verifiedChainId;
    }
    return provider.send(method, params);
  };

  const checkPendingCap = async (address: string): Promise<PendingCapStatus> => {
    const normalized = ethers.getAddress(address);
    const [latestHex, pendingHex] = (await Promise.all([
      call('eth_getTransactionCount', [normalized, 'latest']),
      call('eth_getTransactionCount', [normalized, 'pending']),
    ])) as [string, string];

    const latestNonce = BigInt(latestHex);
    const pendingNonce = BigInt(pendingHex);
    const inFlightCount = pendingNonce >= latestNonce ? pendingNonce - latestNonce : 0n;
    const cap = BigInt(config.network.publicRpcLimits.maxPendingTxPerAccount);

    return {
      latestNonce,
      pendingNonce,
      inFlightCount,
      nearCap: inFlightCount >= cap - 4n,
      atCap: inFlightCount >= cap,
    };
  };

  return {
    provider,
    call,
    checkPendingCap,
    getCallCount: () => callCount,
    destroy: () => provider.destroy(),
  };
}

// ---------------------------------------------------------------------------
// Wallet Loading & Secret Redaction
// ---------------------------------------------------------------------------

export function loadWalletFromEnv(envVarName: string): ethers.Wallet {
  ensureEnvLoaded();
  const raw = (process.env[envVarName] ?? '').trim();
  if (!raw) {
    throw new Error(
      `Missing required environment variable ${envVarName}. Copy .env.example to .env and set ${envVarName} (never commit .env).`,
    );
  }
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(
      `Invalid private key in ${envVarName}: expected a 32-byte hex string (64 hex chars, optional 0x prefix).`,
    );
  }
  const hexKey = raw.startsWith('0x') || raw.startsWith('0X') ? `0x${raw.slice(2)}` : `0x${raw}`;
  if (BigInt(hexKey) === 0n) {
    throw new Error(`Invalid private key in ${envVarName}: private key cannot be zero.`);
  }
  registerSecretHex(hexKey);
  return new ethers.Wallet(hexKey);
}

export function tryLoadWalletFromEnv(envVarName: string): ethers.Wallet | null {
  ensureEnvLoaded();
  const raw = (process.env[envVarName] ?? '').trim();
  if (!raw) return null;
  return loadWalletFromEnv(envVarName);
}

function collectEnvSecrets(): Set<string> {
  const secrets = new Set<string>(loadedSecrets);
  for (const [key, val] of Object.entries(process.env)) {
    if (!val) continue;
    const trimmed = val.trim();
    const upperKey = key.toUpperCase();
    const isLikelySecretKey =
      upperKey.includes('PRIVATE_KEY') ||
      upperKey.includes('SECRET') ||
      upperKey.includes('MNEMONIC') ||
      upperKey.endsWith('_KEY');
    if (isLikelySecretKey && /^(0x)?[0-9a-fA-F]{64}$/.test(trimmed)) {
      const bare = trimmed.toLowerCase().startsWith('0x')
        ? trimmed.toLowerCase().slice(2)
        : trimmed.toLowerCase();
      secrets.add(bare);
      secrets.add(`0x${bare}`);
    }
  }
  return secrets;
}

export function redactSecrets(text: string): string {
  if (!text) return text;
  let out = text;

  // Redact explicit PRIVATE_KEY_*=<value> assignments.
  out = out.replace(/(PRIVATE_KEY_[A-Z0-9_]+\s*=\s*)(['"]?)(?:0x)?[0-9a-fA-F]{64}\2/gi, '$1[REDACTED_SECRET]');

  // Redact explicit privateKey JSON/object fields.
  out = out.replace(
    /("?privateKey"?\s*[:=]\s*["']?)(?:0x)?[0-9a-fA-F]{64}(["']?)/gi,
    '$1[REDACTED_SECRET]$2',
  );

  // Redact any 64-hex-char sequence that matches a loaded private key or secret env value.
  const secrets = collectEnvSecrets();
  if (secrets.size > 0) {
    out = out.replace(/(?:0x)?[0-9a-fA-F]{64}/g, (match) => {
      const lower = match.toLowerCase();
      return secrets.has(lower) ? '[REDACTED_SECRET]' : match;
    });
  }

  return out;
}

export function redactError(
  err: unknown,
  allowedHashes: readonly string[] = [],
): { code: string; message: string } {
  const e = err as Record<string, any> | null | undefined;
  const rawCode = e?.error?.code ?? e?.code ?? 'RPC_OR_EXEC_ERROR';
  const rawMsg = String(e?.error?.message ?? e?.shortMessage ?? e?.message ?? err ?? 'Unknown error');

  const allow = new Set(allowedHashes.map((h) => h.toLowerCase()));
  let scrubbed = redactSecrets(rawMsg);
  scrubbed = scrubbed.replace(/(?:0x)?[0-9a-fA-F]{64,}/g, (match) => {
    const norm = match.toLowerCase().startsWith('0x')
      ? match.toLowerCase()
      : `0x${match.toLowerCase()}`;
    return allow.has(norm) ? match : '[REDACTED_HEX]';
  });

  return {
    code: String(rawCode),
    message: scrubbed.slice(0, 600),
  };
}

// ---------------------------------------------------------------------------
// Frozen Contract ABIs & Enum Names (SPEC_FREEZE.md + IFirewallSponsor.sol)
// ---------------------------------------------------------------------------

export const PAYMENT_CONTEXT_TUPLE =
  '(uint256 chainId, address sender, uint64 nonce, uint64 gasLimit, uint256 maxFeePerGas, uint256 effectivePriorityFeePerGas, (address to, uint256 value, bytes data)[] calls, bytes payerData)';

const RULE_TUPLE =
  '(bool enabled, uint8 authMode, uint64 maxGas, uint128 maxFeePerGas, uint32 minDataLen, uint32 maxDataLen)';

const ARG_CHECK_TUPLE = '(uint16 word, uint8 op, uint256 a, uint256 b)';

const VOUCHER_DATA_TUPLE =
  '(uint64 nonceFrom, uint64 nonceUntil, uint32 epoch, uint64 maxGasLimit, uint128 maxFeePerGas, uint128 budgetWei, bytes32 dataHash)';

export const FIREWALL_SPONSOR_ABI = [
  // ISponsor & IERC165
  `function willPay(${PAYMENT_CONTEXT_TUPLE} ctx) external returns (bool)`,
  'function supportsInterface(bytes4 interfaceId) external view returns (bool)',
  'function registry() external view returns (address)',

  // Policy evaluation & views
  `function checkPayment(${PAYMENT_CONTEXT_TUPLE} ctx) external view returns (uint8 reason, uint8 failedArgIndex, uint256 reserveWei, bytes32 ruleKey, bytes32 voucherId)`,
  'function computeRuleKey(address target, bytes4 selector) external pure returns (bytes32)',
  `function getRule(address target, bytes4 selector) external view returns (${RULE_TUPLE} rule, ${ARG_CHECK_TUPLE}[] checks)`,
  'function remainingBudgetWei(address account) external view returns (uint256)',
  'function budgetWei(address account) external view returns (uint256)',
  'function granted(address account) external view returns (bool)',
  'function voucherSpent(address sender, bytes32 voucherId) external view returns (uint256)',
  'function senderEpoch(address account) external view returns (uint32)',
  'function issuers(address issuer) external view returns (bool)',
  'function globalMaxFeePerGas() external view returns (uint128)',
  'function paused() external view returns (bool)',
  'function owner() external view returns (address)',
  'function operator() external view returns (address)',
  `function voucherDigest(address sender, address target, bytes4 selector, ${VOUCHER_DATA_TUPLE} v) external view returns (bytes32)`,
  'function DOMAIN_SEPARATOR() external view returns (bytes32)',

  // Admin: rules, budgets, issuers, epochs, pause
  `function setRule(address target, bytes4 selector, ${RULE_TUPLE} rule, ${ARG_CHECK_TUPLE}[] checks) external`,
  'function removeRule(address target, bytes4 selector) external',
  'function grantBudget(address[] accounts, uint256 amountWei) external',
  'function topUpBudget(bytes32 batchId, address[] accounts, uint256 addWei) external',
  'function revokeBudget(address[] accounts) external',
  'function setIssuer(address issuer, bool allowed) external',
  'function bumpSenderEpoch(address account) external',
  'function setGlobalMaxFeePerGas(uint128 newCap) external',
  'function setPaused(bool paused_) external',
  'function setOperator(address operator_) external',
  'function transferOwnership(address newOwner) external',

  // SponsorRegistry vault management
  'function setVaultMaxGasPrice(uint256 priceWei) external',
  'function fundAndLock() external payable',
  'function requestVaultExit() external',
  'function claimVaultExit() external',
  'function sweep(address to) external',
  'function lockedBalance() external view returns (uint256)',
  'function vaultStatus() external view returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)',

  // Events
  'event Sponsored(address indexed sender, uint64 indexed nonce, bytes32 indexed ruleKey, uint256 reserveWei, bytes32 voucherId)',
  `event RuleSet(bytes32 indexed ruleKey, address indexed target, bytes4 indexed selector, ${RULE_TUPLE} rule, uint256 checkCount)`,
  'event RuleRemoved(bytes32 indexed ruleKey, address indexed target, bytes4 indexed selector)',
  'event BudgetGranted(address indexed account, uint256 amountWei)',
  'event GrantSkipped(address indexed account, uint256 remainingWei)',
  'event BudgetToppedUp(bytes32 indexed batchId, address indexed account, uint256 addedWei, uint256 remainingWei)',
  'event TopUpBatchSkipped(bytes32 indexed batchId)',
  'event BudgetRevoked(address indexed account, uint256 forfeitedWei)',
  'event IssuerSet(address indexed issuer, bool allowed)',
  'event SenderEpochBumped(address indexed account, uint32 newEpoch)',
  'event GlobalMaxFeePerGasSet(uint128 maxFeePerGas)',
  'event PausedSet(bool paused)',
  'event OperatorSet(address indexed operator)',
  'event OwnershipTransferred(address indexed previousOwner, address indexed newOwner)',
  'event VaultMaxGasPriceSet(uint256 priceWei)',
  'event VaultFundedAndLocked(uint256 amountWei)',
  'event VaultExitRequested(uint256 amountWei)',
  'event VaultExitClaimed(address indexed recipient, uint256 amountWei)',
  'event NativeSwept(address indexed recipient, uint256 amountWei)',

  // Errors
  'error NotOwner()',
  'error NotOperator()',
  'error ZeroAddress()',
  'error InvalidConfig()',
  'error InvalidRule()',
  'error TooManyArgChecks()',
  'error TransferFailed()',
] as const;

export const CHALLENGE_SPONSOR_ABI = [
  `function willPay(${PAYMENT_CONTEXT_TUPLE} ctx) external returns (bool)`,
  `function checkPayment(${PAYMENT_CONTEXT_TUPLE} ctx) external view returns (uint8 decision, uint256 reserveWei, uint256 remainingWei)`,
  'function registry() external view returns (address)',
  'function allowedTarget() external view returns (address)',
  'function allowedSelector() external view returns (bytes4)',
  'function maxGasLimitPerTx() external view returns (uint64)',
  'function owner() external view returns (address)',
  'function operator() external view returns (address)',
  'function paused() external view returns (bool)',
  'function remainingBudgetWei(address account) external view returns (uint256)',
  'function granted(address account) external view returns (bool)',
  'function topUpApplied(bytes32 batchId) external view returns (bool)',
  'function lockedBalance() external view returns (uint256)',
  'function vaultStatus() external view returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)',
  'event QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei)',
  'event BudgetGranted(address indexed account, uint256 amountWei)',
  'event GrantSkipped(address indexed account, uint256 remainingWei)',
  'event BudgetToppedUp(bytes32 indexed batchId, address indexed account, uint256 addedWei, uint256 remainingWei)',
  'event TopUpBatchSkipped(bytes32 indexed batchId)',
  'event BudgetRevoked(address indexed account, uint256 forfeitedWei)',
  'event PausedSet(bool paused)',
] as const;

export const SPONSOR_REGISTRY_ABI = [
  'function lock() external payable',
  'function lockFor(address sponsor) external payable',
  'function lockedBalanceOf(address sponsor) external view returns (uint256)',
  'function setMaxGasPrice(uint256 maxGasPrice) external',
  'function maxGasPriceOf(address sponsor) external view returns (uint256)',
  'function withdraw(uint256 amount) external',
  'function claim() external',
  'function withdrawalOf(address sponsor) external view returns (uint256 amount, uint256 readyBlock)',
  'function getWithdrawDelayBlocks() external view returns (uint256)',
  'function paused() external view returns (bool)',
] as const;

export const REFERENCE_APP_ABI = [
  'function run(uint256 input) external pure returns (uint256)',
  'function ping() external pure returns (bool)',
  'error ZeroInput()',
] as const;

export const REASON_NAMES = [
  'Approved',               // 0
  'Paused',                 // 1
  'WrongChain',             // 2
  'NotSingleCall',          // 3
  'NonZeroValue',           // 4
  'ShortCalldata',          // 5
  'NoRule',                 // 6
  'GasCapExceeded',         // 7
  'FeeCapExceeded',         // 8
  'CalldataLength',         // 9
  'ArgRuleFailed',          // 10
  'NoBudget',               // 11
  'VoucherMissing',         // 12
  'VoucherMalformed',       // 13
  'VoucherEpochRevoked',    // 14
  'NonceOutsideWindow',     // 15
  'VoucherLimits',          // 16
  'DataHashMismatch',       // 17
  'BadSignature',           // 18
  'VoucherBudgetExhausted', // 19
  'SenderMismatch',         // 20
] as const;

export const AUTH_MODE_NAMES = [
  'BUDGET_ONLY',        // 0
  'VOUCHER_ONLY',       // 1
  'BUDGET_AND_VOUCHER', // 2
] as const;

export const OP_NAMES = [
  'NONE',         // 0
  'EQ',           // 1
  'NEQ',          // 2
  'LTE',          // 3
  'GTE',          // 4
  'RANGE',        // 5
  'NONZERO_ADDR', // 6
  'BITMASK_ALL',  // 7
  'BITMASK_ANY',  // 8
] as const;

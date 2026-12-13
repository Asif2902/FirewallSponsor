// SPDX-License-Identifier: Apache-2.0
// FirewallSponsor Preflight Checker: fee & vault health, nonce-window voucher check,
// capped eth_estimateGas (+20% buffer), and checkPayment + willPay dual simulation.

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import {
  type AtlanticConfig,
  type AtlanticRpc,
  type PendingCapStatus,
  FIREWALL_SPONSOR_ABI,
  REASON_NAMES,
  createAtlanticRpc,
  loadConfig,
  redactError,
  redactSecrets,
  tryLoadWalletFromEnv,
} from './config.js';
import {
  type DecodedVoucher,
  VOUCHER_BYTE_LENGTH,
  computeVoucherDigest,
  decodePackedVoucher,
  recoverVoucherIssuer,
} from './voucher.js';

const sponsorIface = new ethers.Interface(FIREWALL_SPONSOR_ABI);

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface PreflightParams {
  sender: string;
  target: string;
  data: string;
  value?: bigint;
  sponsor?: string;
  payerData?: string;
  nonce?: bigint;
  gasLimit?: bigint;
  gasEstimateCeiling?: bigint;
  maxFeePerGas?: bigint;
  maxPriorityFeePerGas?: bigint;
}

export interface PreflightVaultStatus {
  available: boolean;
  lockedWei: bigint | null;
  maxGasPriceWei: bigint | null;
  pendingExitWei: bigint | null;
  exitReadyBlock: bigint | null;
  paused: boolean | null;
  error?: { code: string; message: string };
}

export interface PreflightVoucherCheck {
  present: boolean;
  byteLength: number;
  decoded: DecodedVoucher | null;
  decodeError: string | null;
  nonceInWindow: boolean | null;
  remainingWindowNonces: bigint | null;
  nearWindowEdge: boolean;
  recoveredIssuer: string | null;
  voucherId: string | null;
}

export interface PreflightGasPlan {
  networkGasPriceWei: bigint;
  baseFeePerGasWei: bigint;
  maxFeePerGasWei: bigint;
  maxPriorityFeePerGasWei: bigint;
  effectivePriorityFeePerGasWei: bigint;
  gasEstimateCeiling: bigint;
  estimatedGas: bigint | null;
  estimationError: { code: string; message: string } | null;
  bufferBps: number;
  recommendedGasLimit: bigint;
  gasLimit: bigint;
  upfrontReserveWei: bigint;
}

export interface PreflightCheckPaymentResult {
  available: boolean;
  reasonCode: number | null;
  reason: string | null;
  failedArgIndex: number | null;
  reserveWei: bigint | null;
  ruleKey: string | null;
  voucherId: string | null;
  error?: { code: string; message: string };
}

export interface PreflightWillPayResult {
  available: boolean;
  approved: boolean | null;
  error?: { code: string; message: string };
}

export interface PreflightResult {
  approved: boolean;
  decisionAgreed: boolean;
  sponsor: string;
  sender: string;
  target: string;
  selector: string | null;
  nonce: bigint;
  pendingCap: PendingCapStatus | null;
  vault: PreflightVaultStatus;
  voucher: PreflightVoucherCheck;
  gas: PreflightGasPlan;
  checkPayment: PreflightCheckPaymentResult;
  willPay: PreflightWillPayResult;
  paymentContext: {
    chainId: bigint;
    sender: string;
    nonce: bigint;
    gasLimit: bigint;
    maxFeePerGas: bigint;
    effectivePriorityFeePerGas: bigint;
    calls: Array<{ to: string; value: bigint; data: string }>;
    payerData: string;
  };
  warnings: string[];
}

// ---------------------------------------------------------------------------
// Core Preflight Engine
// ---------------------------------------------------------------------------

export async function runPreflight(
  rpc: AtlanticRpc,
  config: AtlanticConfig,
  params: PreflightParams,
): Promise<PreflightResult> {
  const warnings: string[] = [];

  const sender = ethers.getAddress(params.sender);
  const target = ethers.getAddress(params.target);
  const sponsorRaw = params.sponsor ?? config.firewallSponsorAddress;
  if (!sponsorRaw) {
    throw new Error(
      'Sponsor address is required. Pass --sponsor <address> or set FIREWALL_SPONSOR_ADDRESS in .env.',
    );
  }
  const sponsor = ethers.getAddress(sponsorRaw);

  const data = ethers.hexlify(params.data || '0x');
  const dataBytes = ethers.getBytes(data);
  const selector = dataBytes.length >= 4 ? ethers.hexlify(dataBytes.slice(0, 4)) : null;
  const value = params.value ?? 0n;
  const payerData = ethers.hexlify(params.payerData || '0x');
  const payerDataBytes = ethers.getBytes(payerData);

  // 1. Read gas price, latest block baseFeePerGas, and pending nonce cap in parallel.
  const [gasPriceHex, latestBlock, pendingCap] = await Promise.all([
    rpc.call('eth_gasPrice', []) as Promise<string>,
    rpc.call('eth_getBlockByNumber', ['latest', false]) as Promise<{
      baseFeePerGas?: string | null;
      number?: string;
    } | null>,
    params.nonce === undefined ? rpc.checkPendingCap(sender) : Promise.resolve(null),
  ]);

  const networkGasPriceWei = BigInt(gasPriceHex);
  const baseFeePerGasWei = latestBlock?.baseFeePerGas
    ? BigInt(latestBlock.baseFeePerGas)
    : networkGasPriceWei;

  const configuredMaxFee = ethers.parseUnits(String(config.gas.defaultMaxFeeGwei), 'gwei');
  const tip =
    params.maxPriorityFeePerGas !== undefined
      ? params.maxPriorityFeePerGas
      : ethers.parseUnits(String(config.gas.defaultTipGwei), 'gwei');
  const floorFee =
    networkGasPriceWei > baseFeePerGasWei + tip ? networkGasPriceWei : baseFeePerGasWei + tip;
  const maxFeePerGasWei =
    params.maxFeePerGas !== undefined
      ? params.maxFeePerGas
      : configuredMaxFee >= floorFee
        ? configuredMaxFee
        : floorFee;

  const effectivePriorityFeePerGasWei =
    maxFeePerGasWei > baseFeePerGasWei
      ? maxFeePerGasWei - baseFeePerGasWei < tip
        ? maxFeePerGasWei - baseFeePerGasWei
        : tip
      : 0n;

  const nonce = params.nonce !== undefined ? params.nonce : pendingCap!.pendingNonce;
  if (pendingCap) {
    if (pendingCap.atCap) {
      warnings.push(
        `Sender ${sender} is AT the public RPC pending cap (${pendingCap.inFlightCount.toString()} in-flight txs). Wait for confirmations before broadcasting.`,
      );
    } else if (pendingCap.nearCap) {
      warnings.push(
        `Sender ${sender} is near the pending tx cap (${pendingCap.inFlightCount.toString()} in-flight txs).`,
      );
    }
  }

  // 2. Read vaultStatus() and paused() on sponsor.
  const vault: PreflightVaultStatus = {
    available: false,
    lockedWei: null,
    maxGasPriceWei: null,
    pendingExitWei: null,
    exitReadyBlock: null,
    paused: null,
  };

  try {
    const [vaultRaw, pausedRaw] = (await Promise.all([
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
        'latest',
      ]),
      rpc
        .call('eth_call', [
          { to: sponsor, data: sponsorIface.encodeFunctionData('paused', []) },
          'latest',
        ])
        .catch(() => null),
    ])) as [string, string | null];

    const decodedVault = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);
    vault.available = true;
    vault.lockedWei = BigInt(decodedVault[0]);
    vault.maxGasPriceWei = BigInt(decodedVault[1]);
    vault.pendingExitWei = BigInt(decodedVault[2]);
    vault.exitReadyBlock = BigInt(decodedVault[3]);

    if (pausedRaw && pausedRaw !== '0x') {
      const decodedPaused = sponsorIface.decodeFunctionResult('paused', pausedRaw);
      vault.paused = Boolean(decodedPaused[0]);
    }

    if (vault.paused === true) {
      warnings.push('Sponsor contract is currently PAUSED (willPay will return false).');
    }
    if (vault.pendingExitWei > 0n) {
      warnings.push(
        `Sponsor vault has a pending exit of ${ethers.formatEther(vault.pendingExitWei)} PROS (ready at block ${vault.exitReadyBlock.toString()}). Protocol halts sponsorship while exit is pending.`,
      );
    }
    if (vault.lockedWei === 0n) {
      warnings.push(
        'Sponsor vault locked balance is 0 PROS. Fund and lock PROS via SponsorRegistry before broadcasting.',
      );
    }
    if (vault.maxGasPriceWei === 0n) {
      warnings.push('Sponsor vault maxGasPriceWei is 0. Call setVaultMaxGasPrice before funding.');
    } else if (maxFeePerGasWei > vault.maxGasPriceWei) {
      warnings.push(
        `maxFeePerGas (${ethers.formatUnits(maxFeePerGasWei, 'gwei')} gwei) exceeds sponsor vault maxGasPriceWei (${ethers.formatUnits(vault.maxGasPriceWei, 'gwei')} gwei).`,
      );
    }
  } catch (err) {
    vault.error = redactError(err);
    warnings.push(`Could not query vaultStatus() on sponsor ${sponsor}: ${vault.error.message}`);
  }

  // 3. Inspect 158-byte voucher if provided.
  const voucher: PreflightVoucherCheck = {
    present: payerDataBytes.length > 0,
    byteLength: payerDataBytes.length,
    decoded: null,
    decodeError: null,
    nonceInWindow: null,
    remainingWindowNonces: null,
    nearWindowEdge: false,
    recoveredIssuer: null,
    voucherId: null,
  };

  if (payerDataBytes.length === VOUCHER_BYTE_LENGTH) {
    try {
      const decoded = decodePackedVoucher(payerData);
      voucher.decoded = decoded;
      const inWindow =
        decoded.nonceFrom <= decoded.nonceUntil &&
        nonce >= decoded.nonceFrom &&
        nonce <= decoded.nonceUntil;
      voucher.nonceInWindow = inWindow;

      if (!inWindow) {
        warnings.push(
          `Sender nonce ${nonce.toString()} is OUTSIDE voucher window [${decoded.nonceFrom.toString()}, ${decoded.nonceUntil.toString()}].`,
        );
      } else {
        const remaining = decoded.nonceUntil - nonce;
        voucher.remainingWindowNonces = remaining;
        if (remaining <= 2n) {
          voucher.nearWindowEdge = true;
          warnings.push(
            `Sender nonce ${nonce.toString()} is close to voucher upper bound nonceUntil=${decoded.nonceUntil.toString()} (${remaining.toString()} remaining after this tx).`,
          );
        }
      }

      if (maxFeePerGasWei > decoded.maxFeePerGas) {
        warnings.push(
          `maxFeePerGas (${ethers.formatUnits(maxFeePerGasWei, 'gwei')} gwei) exceeds voucher maxFeePerGas (${ethers.formatUnits(decoded.maxFeePerGas, 'gwei')} gwei).`,
        );
      }

      if (decoded.dataHash !== ethers.ZeroHash && decoded.dataHash !== ethers.keccak256(data)) {
        warnings.push('Voucher dataHash does NOT match keccak256(calldata).');
      }

      if (selector) {
        const signCtx = {
          chainId: BigInt(config.network.chainId),
          verifyingContract: sponsor,
          sender,
          target,
          selector,
        };
        voucher.voucherId = computeVoucherDigest(signCtx, decoded);
        voucher.recoveredIssuer = recoverVoucherIssuer(signCtx, decoded);
      }
    } catch (err) {
      voucher.decodeError = redactError(err).message;
      warnings.push(`Voucher decode failed: ${voucher.decodeError}`);
    }
  } else if (payerDataBytes.length > 0) {
    warnings.push(
      `payerData length is ${payerDataBytes.length} bytes (expected ${VOUCHER_BYTE_LENGTH} bytes for a FirewallSponsor voucher).`,
    );
  }

  // 4. Determine gasEstimateCeiling so capped sponsors don't decline eth_estimateGas.
  let gasEstimateCeiling = params.gasEstimateCeiling;
  let ruleMaxGas: bigint | null = null;
  if (gasEstimateCeiling === undefined) {
    if (selector) {
      try {
        const ruleRaw = (await rpc.call('eth_call', [
          {
            to: sponsor,
            data: sponsorIface.encodeFunctionData('getRule', [target, selector]),
          },
          'latest',
        ])) as string;
        const decodedRule = sponsorIface.decodeFunctionResult('getRule', ruleRaw);
        const rule = decodedRule[0];
        if (rule && rule.enabled && BigInt(rule.maxGas) > 0n) {
          ruleMaxGas = BigInt(rule.maxGas);
        }
      } catch {
        // Sponsor might not implement getRule (e.g. ChallengeSponsor); fall back to policy default.
      }
    }

    let ceiling = ruleMaxGas ?? BigInt(config.policyDefaults.referenceAppMaxGas);
    if (voucher.decoded && voucher.decoded.maxGasLimit > 0n && voucher.decoded.maxGasLimit < ceiling) {
      ceiling = voucher.decoded.maxGasLimit;
    }
    gasEstimateCeiling = ceiling;
  }

  // 5. Run eth_estimateGas with payer, payerData, and explicit gas ceiling.
  let estimatedGas: bigint | null = null;
  let estimationError: { code: string; message: string } | null = null;

  try {
    const estHex = (await rpc.call('eth_estimateGas', [
      {
        from: sender,
        to: target,
        data,
        value: ethers.toQuantity(value),
        gas: ethers.toQuantity(gasEstimateCeiling),
        maxFeePerGas: ethers.toQuantity(maxFeePerGasWei),
        maxPriorityFeePerGas: ethers.toQuantity(tip),
        payer: sponsor,
        payerData,
      },
      'latest',
    ])) as string;
    estimatedGas = BigInt(estHex);
  } catch (err) {
    estimationError = redactError(err);
    warnings.push(`eth_estimateGas failed (using fallback gasLimit): ${estimationError.message}`);
  }

  const bufferBps = Number(config.gas.estimateBufferBps || 12000);
  const recommendedGasLimit =
    estimatedGas !== null
      ? (estimatedGas * BigInt(bufferBps) + 9999n) / 10000n
      : BigInt(config.gas.fallbackGasLimit);

  const gasLimit = params.gasLimit !== undefined ? params.gasLimit : recommendedGasLimit;
  const upfrontReserveWei = gasLimit * maxFeePerGasWei;

  if (ruleMaxGas !== null && gasLimit > ruleMaxGas) {
    warnings.push(
      `Computed gasLimit (${gasLimit.toString()}) exceeds rule.maxGas (${ruleMaxGas.toString()}).`,
    );
  }
  if (voucher.decoded && gasLimit > voucher.decoded.maxGasLimit) {
    warnings.push(
      `Computed gasLimit (${gasLimit.toString()}) exceeds voucher.maxGasLimit (${voucher.decoded.maxGasLimit.toString()}).`,
    );
  }

  // 6. Build PaymentContext and simulate BOTH checkPayment(ctx) and willPay(ctx) [from: sender].
  const paymentContext = {
    chainId: BigInt(config.network.chainId),
    sender,
    nonce,
    gasLimit,
    maxFeePerGas: maxFeePerGasWei,
    effectivePriorityFeePerGas: effectivePriorityFeePerGasWei,
    calls: [{ to: target, value, data }],
    payerData,
  };

  const checkPayment: PreflightCheckPaymentResult = {
    available: false,
    reasonCode: null,
    reason: null,
    failedArgIndex: null,
    reserveWei: null,
    ruleKey: null,
    voucherId: null,
  };

  const willPay: PreflightWillPayResult = {
    available: false,
    approved: null,
  };

  const checkPaymentCalldata = sponsorIface.encodeFunctionData('checkPayment', [paymentContext]);
  const willPayCalldata = sponsorIface.encodeFunctionData('willPay', [paymentContext]);

  const [checkRes, willPayRes] = await Promise.allSettled([
    rpc.call('eth_call', [{ to: sponsor, data: checkPaymentCalldata }, 'latest']) as Promise<string>,
    rpc.call('eth_call', [{ from: sender, to: sponsor, data: willPayCalldata }, 'latest']) as Promise<string>,
  ]);

  if (checkRes.status === 'fulfilled') {
    try {
      const decoded = sponsorIface.decodeFunctionResult('checkPayment', checkRes.value);
      const reasonCode = Number(decoded[0]);
      checkPayment.available = true;
      checkPayment.reasonCode = reasonCode;
      checkPayment.reason = REASON_NAMES[reasonCode] ?? `Unknown(${reasonCode})`;
      checkPayment.failedArgIndex = Number(decoded[1]);
      checkPayment.reserveWei = BigInt(decoded[2]);
      checkPayment.ruleKey = String(decoded[3]);
      checkPayment.voucherId = String(decoded[4]);
    } catch (err) {
      checkPayment.error = redactError(err);
      warnings.push(`Failed to decode checkPayment(ctx): ${checkPayment.error.message}`);
    }
  } else {
    checkPayment.error = redactError(checkRes.reason);
    warnings.push(`checkPayment(ctx) eth_call failed: ${checkPayment.error.message}`);
  }

  if (willPayRes.status === 'fulfilled') {
    try {
      const decoded = sponsorIface.decodeFunctionResult('willPay', willPayRes.value);
      willPay.available = true;
      willPay.approved = Boolean(decoded[0]);
    } catch (err) {
      willPay.error = redactError(err);
      warnings.push(`Failed to decode willPay(ctx): ${willPay.error.message}`);
    }
  } else {
    willPay.error = redactError(willPayRes.reason);
    warnings.push(`willPay(ctx) eth_call failed: ${willPay.error.message}`);
  }

  const checkApproved = checkPayment.available && checkPayment.reasonCode === 0;
  const willPayApproved = willPay.available && willPay.approved === true;
  const decisionAgreed =
    checkPayment.available && willPay.available
      ? checkApproved === willPayApproved
      : false;

  if (checkPayment.available && willPay.available && !decisionAgreed) {
    warnings.push(
      `MISMATCH between checkPayment (${checkPayment.reason}) and willPay (${String(willPay.approved)})!`,
    );
  }

  const approved =
    checkApproved &&
    willPayApproved &&
    decisionAgreed &&
    estimationError === null;

  return {
    approved,
    decisionAgreed,
    sponsor,
    sender,
    target,
    selector,
    nonce,
    pendingCap,
    vault,
    voucher,
    gas: {
      networkGasPriceWei,
      baseFeePerGasWei,
      maxFeePerGasWei,
      maxPriorityFeePerGasWei: tip,
      effectivePriorityFeePerGasWei,
      gasEstimateCeiling,
      estimatedGas,
      estimationError,
      bufferBps,
      recommendedGasLimit,
      gasLimit,
      upfrontReserveWei,
    },
    checkPayment,
    willPay,
    paymentContext,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// Standalone CLI
// ---------------------------------------------------------------------------

function parseFlags(argv: string[]): Record<string, string | boolean> {
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (!arg.startsWith('--')) continue;
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 2) {
      flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
    } else {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    }
  }
  return flags;
}

function getStringFlag(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const name of names) {
    const v = flags[name];
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
  }
  return undefined;
}

function serializeJson(obj: unknown): string {
  return redactSecrets(
    JSON.stringify(
      obj,
      (_key, val) => (typeof val === 'bigint' ? val.toString() : val),
      2,
    ),
  );
}

function printUsage(): void {
  console.log(`Usage: npm run preflight -- --sender <addr> --target <addr> --data <0x...> [options]

Options:
  --sender <address>        Sender EOA address (or use --account A|B|C from .env)
  --account <A|B|C>         Derive sender address from PRIVATE_KEY_<A|B|C>
  --target <address>        Target contract (defaults to ReferenceApp from config)
  --data <0x...>            Calldata hex (required)
  --sponsor <address>       Sponsor address (defaults to FIREWALL_SPONSOR_ADDRESS)
  --voucher <0x...>         Alias for --payer-data (158-byte voucher hex)
  --payer-data <0x...>      Raw payerData hex (default 0x)
  --nonce <uint64>          Explicit sender nonce (default: pending nonce from RPC)
  --gas-limit <uint64>      Override gasLimit instead of eth_estimateGas * 1.20
  --gas-ceiling <uint64>    Override eth_estimateGas gas ceiling
  --max-fee-gwei <num>      Override maxFeePerGas in gwei
  --tip-gwei <num>          Override maxPriorityFeePerGas in gwei
  --value-wei <uint256>     Call value in wei (default 0)
  --help                    Show this message`);
}

async function main(): Promise<void> {
  const flags = parseFlags(process.argv.slice(2));
  if (flags.help || flags.h) {
    printUsage();
    return;
  }

  const config = await loadConfig();
  let sender = getStringFlag(flags, 'sender');
  const accountSlot = getStringFlag(flags, 'account');
  if (!sender && accountSlot) {
    const wallet = tryLoadWalletFromEnv(`PRIVATE_KEY_${accountSlot.toUpperCase()}`);
    if (!wallet) {
      throw new Error(`PRIVATE_KEY_${accountSlot.toUpperCase()} is not configured in .env`);
    }
    sender = wallet.address;
  }
  if (!sender) {
    throw new Error('Missing --sender <address> (or --account A|B|C). Run with --help for usage.');
  }

  const target = getStringFlag(flags, 'target') ?? config.contracts.referenceApp;
  const data = getStringFlag(flags, 'data');
  if (!data) {
    throw new Error('Missing required --data <0x...>. Run with --help for usage.');
  }

  const sponsor = getStringFlag(flags, 'sponsor') ?? config.firewallSponsorAddress ?? undefined;
  const payerData = getStringFlag(flags, 'payer-data', 'voucher') ?? '0x';
  const nonceStr = getStringFlag(flags, 'nonce');
  const gasLimitStr = getStringFlag(flags, 'gas-limit');
  const gasCeilingStr = getStringFlag(flags, 'gas-ceiling');
  const maxFeeGwei = getStringFlag(flags, 'max-fee-gwei');
  const tipGwei = getStringFlag(flags, 'tip-gwei');
  const valueWeiStr = getStringFlag(flags, 'value-wei');

  const rpc = createAtlanticRpc(config);
  try {
    const result = await runPreflight(rpc, config, {
      sender,
      target,
      data,
      value: valueWeiStr !== undefined ? BigInt(valueWeiStr) : 0n,
      sponsor,
      payerData,
      nonce: nonceStr !== undefined ? BigInt(nonceStr) : undefined,
      gasLimit: gasLimitStr !== undefined ? BigInt(gasLimitStr) : undefined,
      gasEstimateCeiling: gasCeilingStr !== undefined ? BigInt(gasCeilingStr) : undefined,
      maxFeePerGas: maxFeeGwei !== undefined ? ethers.parseUnits(maxFeeGwei, 'gwei') : undefined,
      maxPriorityFeePerGas: tipGwei !== undefined ? ethers.parseUnits(tipGwei, 'gwei') : undefined,
    });
    console.log(serializeJson(result));
  } finally {
    rpc.destroy();
  }
}

const isDirectExecution = (() => {
  if (!process.argv[1]) return false;
  const argvPath = path.resolve(process.argv[1]);
  const selfPath = path.resolve(fileURLToPath(import.meta.url));
  return process.platform === 'win32'
    ? argvPath.toLowerCase() === selfPath.toLowerCase()
    : argvPath === selfPath;
})();

if (isDirectExecution) {
  main().catch((err) => {
    console.error(serializeJson({ error: redactError(err) }));
    process.exitCode = 1;
  });
}

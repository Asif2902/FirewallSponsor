// SPDX-License-Identifier: Apache-2.0
// FirewallSponsor Voucher Issuer & Lifecycle CLI: issue, inspect, revoke (dry-run by default).

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import {
  FIREWALL_SPONSOR_ABI,
  createAtlanticRpc,
  loadConfig,
  loadWalletFromEnv,
  redactError,
  redactSecrets,
  tryLoadWalletFromEnv,
} from './config.js';
import {
  type VoucherSignContext,
  computeVoucherDigest,
  decodePackedVoucher,
  recoverVoucherIssuer,
  signVoucher,
} from './voucher.js';

const sponsorIface = new ethers.Interface(FIREWALL_SPONSOR_ABI);

interface ParsedCli {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseCli(argv: string[]): ParsedCli {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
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
    } else {
      positionals.push(arg);
    }
  }

  return {
    command: positionals[0] ?? 'help',
    positionals: positionals.slice(1),
    flags,
  };
}

function getStr(flags: Record<string, string | boolean>, ...names: string[]): string | undefined {
  for (const name of names) {
    const val = flags[name];
    if (typeof val === 'string' && val.trim() !== '') return val.trim();
  }
  return undefined;
}

function hasFlag(flags: Record<string, string | boolean>, name: string): boolean {
  return flags[name] === true || flags[name] === 'true' || flags[name] === '1';
}

function jsonOut(obj: unknown): string {
  return redactSecrets(
    JSON.stringify(
      obj,
      (_key, val) => (typeof val === 'bigint' ? val.toString() : val),
      2,
    ),
  );
}

function resolveSenderAddress(flags: Record<string, string | boolean>): string {
  const direct = getStr(flags, 'sender');
  if (direct) return ethers.getAddress(direct);

  const slot = getStr(flags, 'account');
  if (slot) {
    const w = tryLoadWalletFromEnv(`PRIVATE_KEY_${slot.toUpperCase()}`);
    if (!w) {
      throw new Error(`PRIVATE_KEY_${slot.toUpperCase()} is not configured in .env`);
    }
    return w.address;
  }
  throw new Error('Missing --sender <address> (or --account A|B|C).');
}

function printUsage(): void {
  console.log(`Usage: npm run issuer -- <command> [options]

Commands:
  issue     Sign a 158-byte EIP-712 nonce-window voucher using PRIVATE_KEY_ISSUER
            Options:
              --sender <address> | --account <A|B|C>
              --target <address>          (default: ReferenceApp from config)
              --selector <0x12345678>     (or pass --data <0x...> to derive selector)
              --data <0x...>              Optional full calldata to derive selector
              --exact-data                Bind dataHash = keccak256(--data)
              --data-hash <bytes32>       Explicit dataHash (default: 0x00..00)
              --sponsor <address>         (default: FIREWALL_SPONSOR_ADDRESS)
              --nonce-from <uint64>       (default: sender pending nonce via RPC)
              --nonce-until <uint64>      (default: nonceFrom + windowSize - 1)
              --epoch <uint32>            (default: senderEpoch(sender) via RPC)
              --max-gas <uint64>          (default: policyDefaults.referenceAppMaxGas)
              --max-fee-gwei <num>        (default: policyDefaults.globalMaxFeeGwei)
              --budget-pros <num>         Voucher budget cap in PROS (default: 0.02)
              --budget-wei <uint128>      Voucher budget cap in wei (overrides --budget-pros)
              --chain-id <uint256>        (default: 688689)

  inspect   Decode a 158-byte voucher hex string (and recover issuer if context given)
            Options:
              --payer-data <0x...> | --voucher <0x...>
              --sender <address>          Optional: enables EIP-712 digest & issuer recovery
              --target <address>          Optional: defaults to ReferenceApp when --sender set
              --selector <0x12345678>     Optional: or --data <0x...>
              --sponsor <address>         Optional: defaults to FIREWALL_SPONSOR_ADDRESS
              --chain-id <uint256>        (default: 688689)
              --check-onchain             Optional: verify issuer, epoch & spent via RPC

  revoke    Bump senderEpoch(sender) using PRIVATE_KEY_OPERATOR (DRY-RUN by default)
            Options:
              --sender <address> | --account <A|B|C>
              --sponsor <address>         (default: FIREWALL_SPONSOR_ADDRESS)
              --broadcast                 Actually send the transaction on-chain`);
}

// ---------------------------------------------------------------------------
// Command: issue
// ---------------------------------------------------------------------------

async function handleIssue(flags: Record<string, string | boolean>): Promise<void> {
  const config = await loadConfig();
  const issuerWallet = loadWalletFromEnv('PRIVATE_KEY_ISSUER');
  const sender = resolveSenderAddress(flags);
  const target = ethers.getAddress(getStr(flags, 'target') ?? config.contracts.referenceApp);

  const sponsorRaw = getStr(flags, 'sponsor') ?? config.firewallSponsorAddress;
  if (!sponsorRaw) {
    throw new Error(
      'Sponsor address is required. Pass --sponsor <address> or set FIREWALL_SPONSOR_ADDRESS in .env.',
    );
  }
  const sponsor = ethers.getAddress(sponsorRaw);

  const dataHex = getStr(flags, 'data');
  let selector = getStr(flags, 'selector');
  if (!selector && dataHex) {
    const dataBytes = ethers.getBytes(dataHex);
    if (dataBytes.length < 4) {
      throw new Error(`--data must be at least 4 bytes to derive selector, got ${dataBytes.length}`);
    }
    selector = ethers.hexlify(dataBytes.slice(0, 4));
  }
  if (!selector) {
    selector = config.policyDefaults.referenceAppRunSelector;
  }

  let dataHash = getStr(flags, 'data-hash') ?? ethers.ZeroHash;
  if (hasFlag(flags, 'exact-data')) {
    if (!dataHex) {
      throw new Error('--exact-data requires --data <0x...>');
    }
    dataHash = ethers.keccak256(dataHex);
  }

  const chainId = BigInt(getStr(flags, 'chain-id') ?? config.network.chainId);
  const nonceFromStr = getStr(flags, 'nonce-from');
  const nonceUntilStr = getStr(flags, 'nonce-until');
  const epochStr = getStr(flags, 'epoch');

  const needsRpc = nonceFromStr === undefined || epochStr === undefined;
  let nonceFrom: bigint;
  let epoch: number;

  if (needsRpc) {
    const rpc = createAtlanticRpc(config);
    try {
      const [fetchedNonce, fetchedEpoch] = await Promise.all([
        nonceFromStr !== undefined
          ? Promise.resolve(BigInt(nonceFromStr))
          : rpc
              .call('eth_getTransactionCount', [sender, 'pending'])
              .then((hex: string) => BigInt(hex)),
        epochStr !== undefined
          ? Promise.resolve(Number(epochStr))
          : rpc
              .call('eth_call', [
                {
                  to: sponsor,
                  data: sponsorIface.encodeFunctionData('senderEpoch', [sender]),
                },
                'latest',
              ])
              .then((raw: string) => Number(sponsorIface.decodeFunctionResult('senderEpoch', raw)[0])),
      ]);
      nonceFrom = fetchedNonce;
      epoch = fetchedEpoch;
    } finally {
      rpc.destroy();
    }
  } else {
    nonceFrom = BigInt(nonceFromStr);
    epoch = Number(epochStr);
  }

  const windowSize = BigInt(config.policyDefaults.defaultVoucherWindowSize || 20);
  const nonceUntil =
    nonceUntilStr !== undefined ? BigInt(nonceUntilStr) : nonceFrom + windowSize - 1n;

  if (nonceFrom > nonceUntil) {
    throw new Error(
      `Invalid nonce window: nonceFrom (${nonceFrom.toString()}) > nonceUntil (${nonceUntil.toString()})`,
    );
  }

  const maxGasLimit = BigInt(getStr(flags, 'max-gas') ?? config.policyDefaults.referenceAppMaxGas);
  const maxFeePerGas = ethers.parseUnits(
    getStr(flags, 'max-fee-gwei') ?? config.policyDefaults.globalMaxFeeGwei,
    'gwei',
  );
  const budgetWeiStr = getStr(flags, 'budget-wei');
  const budgetWei =
    budgetWeiStr !== undefined
      ? BigInt(budgetWeiStr)
      : ethers.parseEther(getStr(flags, 'budget-pros') ?? '0.02');

  const ctx: VoucherSignContext = {
    chainId,
    verifyingContract: sponsor,
    sender,
    target,
    selector,
  };

  const signed = signVoucher(issuerWallet, ctx, {
    nonceFrom,
    nonceUntil,
    epoch,
    maxGasLimit,
    maxFeePerGas,
    budgetWei,
    dataHash,
  });

  console.log(
    jsonOut({
      action: 'issue',
      payerData: signed.payerData,
      voucherId: signed.voucherId,
      domainSeparator: signed.domainSeparator,
      issuer: signed.issuer,
      context: {
        chainId,
        sponsor,
        sender,
        target,
        selector,
      },
      decoded: {
        ...signed.voucher,
        maxFeeGwei: ethers.formatUnits(signed.voucher.maxFeePerGas, 'gwei'),
        budgetPros: ethers.formatEther(signed.voucher.budgetWei),
      },
    }),
  );
}

// ---------------------------------------------------------------------------
// Command: inspect
// ---------------------------------------------------------------------------

async function handleInspect(
  positionals: string[],
  flags: Record<string, string | boolean>,
): Promise<void> {
  const config = await loadConfig();
  const payerData = getStr(flags, 'payer-data', 'voucher') ?? positionals[0];
  if (!payerData) {
    throw new Error('Missing --payer-data <0x...> (158-byte voucher hex).');
  }

  const decoded = decodePackedVoucher(payerData);
  const senderRaw = getStr(flags, 'sender');
  const slot = getStr(flags, 'account');
  let sender: string | null = senderRaw ? ethers.getAddress(senderRaw) : null;
  if (!sender && slot) {
    const w = tryLoadWalletFromEnv(`PRIVATE_KEY_${slot.toUpperCase()}`);
    if (w) sender = w.address;
  }

  const sponsorRaw = getStr(flags, 'sponsor') ?? config.firewallSponsorAddress;
  const sponsor = sponsorRaw ? ethers.getAddress(sponsorRaw) : null;
  const targetRaw = getStr(flags, 'target') ?? config.contracts.referenceApp;
  const target = targetRaw ? ethers.getAddress(targetRaw) : null;

  let selector = getStr(flags, 'selector') ?? null;
  const dataHex = getStr(flags, 'data');
  if (!selector && dataHex) {
    const dataBytes = ethers.getBytes(dataHex);
    if (dataBytes.length >= 4) {
      selector = ethers.hexlify(dataBytes.slice(0, 4));
    }
  }
  if (!selector && sender && target === config.contracts.referenceApp) {
    selector = config.policyDefaults.referenceAppRunSelector;
  }

  const chainId = BigInt(getStr(flags, 'chain-id') ?? config.network.chainId);

  let recovery: {
    context: VoucherSignContext;
    voucherId: string;
    recoveredIssuer: string;
  } | null = null;

  let onchain: {
    issuerAllowed: boolean;
    currentSenderEpoch: number;
    epochMatches: boolean;
    voucherSpentWei: bigint;
    remainingVoucherBudgetWei: bigint;
  } | null = null;

  if (sender && target && selector && sponsor) {
    const ctx: VoucherSignContext = {
      chainId,
      verifyingContract: sponsor,
      sender,
      target,
      selector,
    };
    const voucherId = computeVoucherDigest(ctx, decoded);
    const recoveredIssuer = recoverVoucherIssuer(ctx, decoded);
    recovery = { context: ctx, voucherId, recoveredIssuer };

    if (hasFlag(flags, 'check-onchain')) {
      const rpc = createAtlanticRpc(config);
      try {
        const [allowedRaw, epochRaw, spentRaw] = (await Promise.all([
          rpc.call('eth_call', [
            { to: sponsor, data: sponsorIface.encodeFunctionData('issuers', [recoveredIssuer]) },
            'latest',
          ]),
          rpc.call('eth_call', [
            { to: sponsor, data: sponsorIface.encodeFunctionData('senderEpoch', [sender]) },
            'latest',
          ]),
          rpc.call('eth_call', [
            {
              to: sponsor,
              data: sponsorIface.encodeFunctionData('voucherSpent', [sender, voucherId]),
            },
            'latest',
          ]),
        ])) as [string, string, string];

        const issuerAllowed = Boolean(sponsorIface.decodeFunctionResult('issuers', allowedRaw)[0]);
        const currentSenderEpoch = Number(
          sponsorIface.decodeFunctionResult('senderEpoch', epochRaw)[0],
        );
        const voucherSpentWei = BigInt(
          sponsorIface.decodeFunctionResult('voucherSpent', spentRaw)[0],
        );
        const remainingVoucherBudgetWei =
          decoded.budgetWei > voucherSpentWei ? decoded.budgetWei - voucherSpentWei : 0n;

        onchain = {
          issuerAllowed,
          currentSenderEpoch,
          epochMatches: currentSenderEpoch === decoded.epoch,
          voucherSpentWei,
          remainingVoucherBudgetWei,
        };
      } finally {
        rpc.destroy();
      }
    }
  }

  console.log(
    jsonOut({
      action: 'inspect',
      byteLength: ethers.getBytes(payerData).length,
      decoded: {
        ...decoded,
        maxFeeGwei: ethers.formatUnits(decoded.maxFeePerGas, 'gwei'),
        budgetPros: ethers.formatEther(decoded.budgetWei),
      },
      recovery,
      onchain,
    }),
  );
}

// ---------------------------------------------------------------------------
// Command: revoke (bumpSenderEpoch — DRY-RUN by default)
// ---------------------------------------------------------------------------

async function handleRevoke(flags: Record<string, string | boolean>): Promise<void> {
  const config = await loadConfig();
  const operatorWallet = loadWalletFromEnv('PRIVATE_KEY_OPERATOR');
  const sender = resolveSenderAddress(flags);
  const sponsorRaw = getStr(flags, 'sponsor') ?? config.firewallSponsorAddress;
  if (!sponsorRaw) {
    throw new Error(
      'Sponsor address is required. Pass --sponsor <address> or set FIREWALL_SPONSOR_ADDRESS in .env.',
    );
  }
  const sponsor = ethers.getAddress(sponsorRaw);
  const broadcast = hasFlag(flags, 'broadcast');

  const calldata = sponsorIface.encodeFunctionData('bumpSenderEpoch', [sender]);

  const rpc = createAtlanticRpc(config);
  try {
    const epochRaw = (await rpc.call('eth_call', [
      { to: sponsor, data: sponsorIface.encodeFunctionData('senderEpoch', [sender]) },
      'latest',
    ])) as string;
    const currentEpoch = Number(sponsorIface.decodeFunctionResult('senderEpoch', epochRaw)[0]);

    let simulationOk = false;
    let simulationError: { code: string; message: string } | null = null;
    let estimatedGas: bigint | null = null;

    try {
      await rpc.call('eth_call', [{ from: operatorWallet.address, to: sponsor, data: calldata }, 'latest']);
      simulationOk = true;
      const estHex = (await rpc.call('eth_estimateGas', [
        { from: operatorWallet.address, to: sponsor, data: calldata },
        'latest',
      ])) as string;
      estimatedGas = BigInt(estHex);
    } catch (err) {
      simulationError = redactError(err);
    }

    if (!broadcast) {
      console.log(
        jsonOut({
          mode: 'DRY_RUN',
          action: 'revoke',
          method: 'bumpSenderEpoch(address)',
          sponsor,
          operator: operatorWallet.address,
          sender,
          currentEpoch,
          nextEpoch: currentEpoch + 1,
          calldata,
          simulationOk,
          simulationError,
          estimatedGas,
          note: 'DRY-RUN only. Pass --broadcast to execute bumpSenderEpoch on Pharos Atlantic.',
        }),
      );
      return;
    }

    if (!simulationOk) {
      throw new Error(
        `Refusing to broadcast bumpSenderEpoch because simulation failed: ${simulationError?.message ?? 'unknown error'}`,
      );
    }

    const connectedOperator = operatorWallet.connect(rpc.provider);
    const tx = await connectedOperator.sendTransaction({
      to: sponsor,
      data: calldata,
      gasLimit: estimatedGas ? (estimatedGas * 12000n + 9999n) / 10000n : undefined,
    });
    const receipt = await tx.wait(1, config.gas.receiptTimeoutSeconds * 1000);

    let newEpoch: number | null = null;
    if (receipt) {
      for (const log of receipt.logs) {
        if (log.address.toLowerCase() !== sponsor.toLowerCase()) continue;
        try {
          const parsed = sponsorIface.parseLog({ topics: [...log.topics], data: log.data });
          if (parsed && parsed.name === 'SenderEpochBumped') {
            newEpoch = Number(parsed.args[1]);
          }
        } catch {
          // Ignore non-matching logs.
        }
      }
    }

    console.log(
      jsonOut({
        mode: 'BROADCAST',
        action: 'revoke',
        method: 'bumpSenderEpoch(address)',
        sponsor,
        operator: operatorWallet.address,
        sender,
        previousEpoch: currentEpoch,
        newEpoch: newEpoch ?? currentEpoch + 1,
        txHash: tx.hash,
        blockNumber: receipt?.blockNumber ?? null,
        status: receipt?.status ?? null,
        explorer: `${config.network.explorerUrl}/tx/${tx.hash}`,
      }),
    );
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Entry Point
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const { command, positionals, flags } = parseCli(process.argv.slice(2));
  if (command === 'help' || flags.help || flags.h) {
    printUsage();
    return;
  }

  switch (command) {
    case 'issue':
      await handleIssue(flags);
      break;
    case 'inspect':
      await handleInspect(positionals, flags);
      break;
    case 'revoke':
      await handleRevoke(flags);
      break;
    default:
      throw new Error(`Unknown issuer subcommand "${command}". Expected: issue, inspect, revoke.`);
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
    console.error(jsonOut({ error: redactError(err) }));
    process.exitCode = 1;
  });
}

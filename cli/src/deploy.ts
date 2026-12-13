// SPDX-License-Identifier: Apache-2.0
// FirewallSponsor Deployment & Administration CLI for Pharos Atlantic Testnet (Chain ID 688689).
// STRICTLY DRY-RUN by default until `--broadcast` is explicitly passed.

import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import {
  type AtlanticConfig,
  type AtlanticRpc,
  AUTH_MODE_NAMES,
  FIREWALL_SPONSOR_ABI,
  OP_NAMES,
  PROJECT_ROOT,
  SPONSOR_REGISTRY_ABI,
  createAtlanticRpc,
  loadConfig,
  loadWalletFromEnv,
  redactError,
  redactSecrets,
  tryLoadWalletFromEnv,
} from './config.js';
import { WILLPAY_SELECTOR } from './tx53.js';

const ERC165_INTERFACE_ID = '0x01ffc9a7';
const INVALID_INTERFACE_ID = '0xffffffff';

const sponsorIface = new ethers.Interface(FIREWALL_SPONSOR_ABI);
const registryIface = new ethers.Interface(SPONSOR_REGISTRY_ABI);

// ---------------------------------------------------------------------------
// CLI Parsing & Formatting Helpers
// ---------------------------------------------------------------------------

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
    const v = flags[name];
    if (typeof v === 'string' && v.trim() !== '') return v.trim();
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

function requireSponsorAddress(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): string {
  const raw = getStr(flags, 'sponsor') ?? config.firewallSponsorAddress;
  if (!raw) {
    throw new Error(
      'FirewallSponsor address is required. Set FIREWALL_SPONSOR_ADDRESS in .env or pass --sponsor <address>.',
    );
  }
  return ethers.getAddress(raw);
}

function parseAuthMode(raw: string | undefined): number {
  const normalized = (raw ?? 'budget').trim().toLowerCase();
  if (normalized === 'budget' || normalized === 'budget_only' || normalized === '0') return 0;
  if (normalized === 'voucher' || normalized === 'voucher_only' || normalized === '1') return 1;
  if (
    normalized === 'both' ||
    normalized === 'budget_and_voucher' ||
    normalized === 'budget+voucher' ||
    normalized === '2'
  ) {
    return 2;
  }
  throw new Error(
    `Invalid --auth-mode "${raw}". Expected: budget, voucher, or both (0, 1, 2).`,
  );
}

interface ExecWriteOptions {
  rpc: AtlanticRpc;
  config: AtlanticConfig;
  wallet: ethers.Wallet;
  to: string;
  data: string;
  value?: bigint;
  broadcast: boolean;
  action: string;
  method: string;
  extra?: Record<string, unknown>;
}

async function simulateOrBroadcastWrite(opts: ExecWriteOptions): Promise<void> {
  const value = opts.value ?? 0n;
  const txPreview: Record<string, string> = {
    from: opts.wallet.address,
    to: opts.to,
    data: opts.data,
    value: ethers.toQuantity(value),
  };

  let simulationOk = false;
  let simulationError: { code: string; message: string } | null = null;
  let estimatedGas: bigint | null = null;

  try {
    await opts.rpc.call('eth_call', [txPreview, 'latest']);
    simulationOk = true;
    const estHex = (await opts.rpc.call('eth_estimateGas', [txPreview, 'latest'])) as string;
    estimatedGas = BigInt(estHex);
  } catch (err) {
    simulationError = redactError(err);
  }

  if (!opts.broadcast) {
    console.log(
      jsonOut({
        mode: 'DRY_RUN',
        action: opts.action,
        method: opts.method,
        from: opts.wallet.address,
        to: opts.to,
        valueWei: value,
        valuePros: ethers.formatEther(value),
        calldata: opts.data,
        simulationOk,
        simulationError,
        estimatedGas,
        ...(opts.extra ?? {}),
        note: 'DRY-RUN only (no transaction sent). Pass --broadcast to submit to Pharos Atlantic.',
      }),
    );
    return;
  }

  if (!simulationOk) {
    throw new Error(
      `Refusing to broadcast ${opts.action} (${opts.method}) because simulation reverted: ${simulationError?.message ?? 'unknown error'}`,
    );
  }

  const signer = opts.wallet.connect(opts.rpc.provider);
  const gasLimit =
    estimatedGas !== null
      ? (estimatedGas * BigInt(opts.config.gas.estimateBufferBps || 12000) + 9999n) / 10000n
      : undefined;

  const tx = await signer.sendTransaction({
    to: opts.to,
    data: opts.data,
    value,
    gasLimit,
  });

  const receipt = await tx.wait(1, opts.config.gas.receiptTimeoutSeconds * 1000);
  const decodedLogs: Array<{ name: string; args: Record<string, unknown> }> = [];

  if (receipt) {
    for (const log of receipt.logs) {
      if (log.address.toLowerCase() !== opts.to.toLowerCase()) continue;
      try {
        const parsed = sponsorIface.parseLog({ topics: [...log.topics], data: log.data });
        if (parsed) {
          const argsObj: Record<string, unknown> = {};
          parsed.fragment.inputs.forEach((inp, idx) => {
            argsObj[inp.name || `arg${idx}`] = parsed.args[idx];
          });
          decodedLogs.push({ name: parsed.name, args: argsObj });
        }
      } catch {
        // Ignore logs from external contracts (e.g. SponsorRegistry).
      }
    }
  }

  console.log(
    jsonOut({
      mode: 'BROADCAST',
      action: opts.action,
      method: opts.method,
      from: opts.wallet.address,
      to: opts.to,
      valueWei: value,
      txHash: tx.hash,
      blockNumber: receipt?.blockNumber ?? null,
      status: receipt?.status ?? null,
      gasUsed: receipt?.gasUsed ?? null,
      events: decodedLogs,
      ...(opts.extra ?? {}),
      explorer: `${opts.config.network.explorerUrl}/tx/${tx.hash}`,
    }),
  );
}

// ---------------------------------------------------------------------------
// Subcommand: deploy
// ---------------------------------------------------------------------------

interface FoundryArtifact {
  abi: ethers.InterfaceAbi;
  bytecode?: { object?: string };
}

async function handleDeploy(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const artifactPath = path.join(
    PROJECT_ROOT,
    'contracts',
    'out',
    'FirewallSponsor.sol',
    'FirewallSponsor.json',
  );

  if (!existsSync(artifactPath)) {
    throw new Error(
      `Compiled artifact not found at ${artifactPath}. Run "npm run build:contracts" first.`,
    );
  }

  const artifact = JSON.parse(await readFile(artifactPath, 'utf8')) as FoundryArtifact;
  const bytecodeRaw = artifact.bytecode?.object;
  if (!bytecodeRaw || bytecodeRaw === '0x') {
    throw new Error(`Artifact at ${artifactPath} is missing deployable bytecode.`);
  }
  const bytecode = bytecodeRaw.startsWith('0x') ? bytecodeRaw : `0x${bytecodeRaw}`;

  const deployer = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const registry = ethers.getAddress(getStr(flags, 'registry') ?? config.contracts.sponsorRegistry);

  const operatorWallet = tryLoadWalletFromEnv('PRIVATE_KEY_OPERATOR');
  const operator = ethers.getAddress(
    getStr(flags, 'operator') ?? operatorWallet?.address ?? deployer.address,
  );

  const issuerWallet = tryLoadWalletFromEnv('PRIVATE_KEY_ISSUER');
  const initialIssuer = ethers.getAddress(
    getStr(flags, 'issuer') ?? issuerWallet?.address ?? ethers.ZeroAddress,
  );

  const globalMaxFeeGwei =
    getStr(flags, 'global-max-fee-gwei') ?? config.policyDefaults.globalMaxFeeGwei;
  const globalMaxFeeWei = ethers.parseUnits(globalMaxFeeGwei, 'gwei');
  const broadcast = hasFlag(flags, 'broadcast');

  const factory = new ethers.ContractFactory(artifact.abi, bytecode, deployer);
  const deployTx = await factory.getDeployTransaction(
    registry,
    operator,
    initialIssuer,
    globalMaxFeeWei,
  );

  const rpc = createAtlanticRpc(config);
  try {
    const [pendingNonceHex, balanceHex] = (await Promise.all([
      rpc.call('eth_getTransactionCount', [deployer.address, 'pending']),
      rpc.call('eth_getBalance', [deployer.address, 'latest']),
    ])) as [string, string];

    const pendingNonce = Number(BigInt(pendingNonceHex));
    const deployerBalanceWei = BigInt(balanceHex);
    const predictedAddress = ethers.getCreateAddress({
      from: deployer.address,
      nonce: pendingNonce,
    });

    let estimatedGas: bigint | null = null;
    let estimationError: { code: string; message: string } | null = null;
    try {
      const estHex = (await rpc.call('eth_estimateGas', [
        { from: deployer.address, data: deployTx.data },
        'latest',
      ])) as string;
      estimatedGas = BigInt(estHex);
    } catch (err) {
      estimationError = redactError(err);
    }

    const constructorArgs = {
      registry,
      operator,
      initialIssuer,
      globalMaxFeePerGasWei: globalMaxFeeWei,
      globalMaxFeeGwei,
    };

    if (!broadcast) {
      console.log(
        jsonOut({
          mode: 'DRY_RUN',
          action: 'deploy',
          artifact: path.relative(PROJECT_ROOT, artifactPath),
          bytecodeBytes: ethers.getBytes(bytecode).length,
          deployer: deployer.address,
          deployerNonce: pendingNonce,
          deployerBalancePros: ethers.formatEther(deployerBalanceWei),
          constructorArgs,
          predictedAddress,
          estimatedGas,
          estimationError,
          note: 'DRY-RUN only (no deployment broadcast). Pass --broadcast to deploy FirewallSponsor to Pharos Atlantic.',
        }),
      );
      return;
    }

    if (estimationError) {
      throw new Error(`Deployment gas estimation failed: ${estimationError.message}`);
    }

    const connectedFactory = new ethers.ContractFactory(
      artifact.abi,
      bytecode,
      deployer.connect(rpc.provider),
    );
    const gasLimit =
      estimatedGas !== null
        ? (estimatedGas * BigInt(config.gas.estimateBufferBps || 12000) + 9999n) / 10000n
        : undefined;

    const contract = await connectedFactory.deploy(
      registry,
      operator,
      initialIssuer,
      globalMaxFeeWei,
      gasLimit ? { gasLimit } : {},
    );
    const deploymentTx = contract.deploymentTransaction();
    await contract.waitForDeployment();
    const deployedAddress = await contract.getAddress();
    const receipt = deploymentTx
      ? await deploymentTx.wait(1, config.gas.receiptTimeoutSeconds * 1000)
      : null;

    console.log(
      jsonOut({
        mode: 'BROADCAST',
        action: 'deploy',
        deployer: deployer.address,
        constructorArgs,
        deployedAddress,
        txHash: deploymentTx?.hash ?? null,
        blockNumber: receipt?.blockNumber ?? null,
        gasUsed: receipt?.gasUsed ?? null,
        explorerContract: `${config.network.explorerUrl}/address/${deployedAddress}`,
        explorerTx: deploymentTx ? `${config.network.explorerUrl}/tx/${deploymentTx.hash}` : null,
        nextStep: `Set FIREWALL_SPONSOR_ADDRESS=${deployedAddress} in .env (contract deploys paused).`,
      }),
    );
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: configure-reference
// ---------------------------------------------------------------------------

async function handleConfigureReference(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const target = ethers.getAddress(getStr(flags, 'target') ?? config.contracts.referenceApp);
  const selector = getStr(flags, 'selector') ?? config.policyDefaults.referenceAppRunSelector;
  const authMode = parseAuthMode(getStr(flags, 'auth-mode'));
  const maxGas = BigInt(getStr(flags, 'max-gas') ?? config.policyDefaults.referenceAppMaxGas);
  const maxFeeGwei = getStr(flags, 'max-fee-gwei') ?? '0';
  const maxFeePerGas = maxFeeGwei === '0' ? 0n : ethers.parseUnits(maxFeeGwei, 'gwei');
  const broadcast = hasFlag(flags, 'broadcast');

  const rule = {
    enabled: true,
    authMode,
    maxGas,
    maxFeePerGas,
    minDataLen: 36,
    maxDataLen: 36,
  };

  // Word 0 (`uint256 input` of ReferenceApp.run(uint256)): Op.GTE (4), a = 1 -> rejects run(0)!
  const checks = [
    {
      word: 0,
      op: 4, // IFirewallSponsor.Op.GTE
      a: 1n,
      b: 0n,
    },
  ];

  const data = sponsorIface.encodeFunctionData('setRule', [target, selector, rule, checks]);

  const rpc = createAtlanticRpc(config);
  try {
    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'configure-reference',
      method: 'setRule(address,bytes4,Rule,ArgCheck[])',
      extra: {
        target,
        selector,
        rule: {
          ...rule,
          authModeName: AUTH_MODE_NAMES[authMode] ?? `Unknown(${authMode})`,
        },
        checks: checks.map((c) => ({
          ...c,
          opName: OP_NAMES[c.op] ?? `Unknown(${c.op})`,
        })),
      },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: grant-budgets
// ---------------------------------------------------------------------------

async function handleGrantBudgets(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const operator =
    tryLoadWalletFromEnv('PRIVATE_KEY_OPERATOR') ?? loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const broadcast = hasFlag(flags, 'broadcast');

  const accountsCsv = getStr(flags, 'accounts');
  let accounts: string[] = [];
  if (accountsCsv) {
    accounts = accountsCsv
      .split(',')
      .map((a) => a.trim())
      .filter(Boolean)
      .map((a) => ethers.getAddress(a));
  } else {
    const walletA = tryLoadWalletFromEnv('PRIVATE_KEY_A');
    const walletB = tryLoadWalletFromEnv('PRIVATE_KEY_B');
    if (walletA) accounts.push(walletA.address);
    if (walletB) accounts.push(walletB.address);
  }

  if (accounts.length === 0) {
    throw new Error(
      'No recipient accounts found. Populate PRIVATE_KEY_A / PRIVATE_KEY_B in .env or pass --accounts 0x...,0x....',
    );
  }

  const weiStr = getStr(flags, 'wei');
  const amountWei =
    weiStr !== undefined ? BigInt(weiStr) : ethers.parseEther(getStr(flags, 'pros') ?? '0.02');

  const data = sponsorIface.encodeFunctionData('grantBudget', [accounts, amountWei]);

  const rpc = createAtlanticRpc(config);
  try {
    const existing = await Promise.all(
      accounts.map(async (account) => {
        const [grantedRaw, remRaw] = (await Promise.all([
          rpc.call('eth_call', [
            { to: sponsor, data: sponsorIface.encodeFunctionData('granted', [account]) },
            'latest',
          ]),
          rpc.call('eth_call', [
            { to: sponsor, data: sponsorIface.encodeFunctionData('remainingBudgetWei', [account]) },
            'latest',
          ]),
        ])) as [string, string];
        return {
          account,
          alreadyGranted: Boolean(sponsorIface.decodeFunctionResult('granted', grantedRaw)[0]),
          currentRemainingWei: BigInt(
            sponsorIface.decodeFunctionResult('remainingBudgetWei', remRaw)[0],
          ),
        };
      }),
    );

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: operator,
      to: sponsor,
      data,
      broadcast,
      action: 'grant-budgets',
      method: 'grantBudget(address[],uint256)',
      extra: {
        amountWei,
        amountPros: ethers.formatEther(amountWei),
        recipients: existing,
      },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: set-vault-cap
// ---------------------------------------------------------------------------

async function handleSetVaultCap(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const gweiStr = getStr(flags, 'gwei') ?? config.policyDefaults.vaultMaxGasPriceGwei;
  const priceWei = ethers.parseUnits(gweiStr, 'gwei');
  const broadcast = hasFlag(flags, 'broadcast');

  const data = sponsorIface.encodeFunctionData('setVaultMaxGasPrice', [priceWei]);

  const rpc = createAtlanticRpc(config);
  try {
    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'set-vault-cap',
      method: 'setVaultMaxGasPrice(uint256)',
      extra: {
        maxGasPriceGwei: gweiStr,
        maxGasPriceWei: priceWei,
      },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: fund-lock
// ---------------------------------------------------------------------------

async function handleFundLock(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const prosStr = getStr(flags, 'pros') ?? (process.env.VAULT_FUND_PROS || '').trim();
  if (!prosStr) {
    throw new Error('Missing --pros <amount> (or set VAULT_FUND_PROS in .env).');
  }
  const valueWei = ethers.parseEther(prosStr);
  if (valueWei <= 0n) {
    throw new Error('--pros must be > 0');
  }
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('fundAndLock', []);

  const rpc = createAtlanticRpc(config);
  try {
    const [vaultRaw, balHex] = (await Promise.all([
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
        'latest',
      ]),
      rpc.call('eth_getBalance', [owner.address, 'latest']),
    ])) as [string, string];

    const decodedVault = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);
    const currentLockedWei = BigInt(decodedVault[0]);
    const currentMaxGasPriceWei = BigInt(decodedVault[1]);
    const deployerBalanceWei = BigInt(balHex);
    const warnings: string[] = [];

    if (currentMaxGasPriceWei === 0n) {
      warnings.push(
        'Vault maxGasPriceWei is currently 0! Run "npm run deploy -- set-vault-cap --gwei 20 --broadcast" first.',
      );
    }
    if (deployerBalanceWei < valueWei) {
      warnings.push(
        `Deployer balance (${ethers.formatEther(deployerBalanceWei)} PROS) is lower than requested fund amount (${prosStr} PROS).`,
      );
    }

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      value: valueWei,
      broadcast,
      action: 'fund-lock',
      method: 'fundAndLock()',
      extra: {
        currentLockedPros: ethers.formatEther(currentLockedWei),
        currentMaxGasPriceGwei: ethers.formatUnits(currentMaxGasPriceWei, 'gwei'),
        deployerBalancePros: ethers.formatEther(deployerBalanceWei),
        warnings,
      },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: pause / unpause
// ---------------------------------------------------------------------------

async function handleSetPaused(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
  targetPaused: boolean,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const wallet = targetPaused
    ? (tryLoadWalletFromEnv('PRIVATE_KEY_OPERATOR') ?? loadWalletFromEnv('PRIVATE_KEY_DEPLOYER'))
    : loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('setPaused', [targetPaused]);

  const rpc = createAtlanticRpc(config);
  try {
    const warnings: string[] = [];
    if (!targetPaused) {
      const vaultRaw = (await rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
        'latest',
      ])) as string;
      const v = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);
      if (BigInt(v[0]) === 0n) {
        warnings.push('Sponsor vault has 0 locked PROS. Fund and lock PROS before unpausing.');
      }
      if (BigInt(v[2]) > 0n) {
        warnings.push('Sponsor vault has a pending exit; protocol will still reject sponsored txs.');
      }
    }

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet,
      to: sponsor,
      data,
      broadcast,
      action: targetPaused ? 'pause' : 'unpause',
      method: `setPaused(${String(targetPaused)})`,
      extra: { targetPaused, warnings },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: set-issuer
// ---------------------------------------------------------------------------

async function handleSetIssuer(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const issuerWallet = tryLoadWalletFromEnv('PRIVATE_KEY_ISSUER');
  const issuerRaw = getStr(flags, 'issuer') ?? issuerWallet?.address;
  if (!issuerRaw) {
    throw new Error('Missing --issuer <address> (or set PRIVATE_KEY_ISSUER in .env).');
  }
  const issuer = ethers.getAddress(issuerRaw);
  const allowedRaw = getStr(flags, 'allowed');
  const allowed = allowedRaw === undefined ? true : allowedRaw.toLowerCase() !== 'false';
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('setIssuer', [issuer, allowed]);

  const rpc = createAtlanticRpc(config);
  try {
    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'set-issuer',
      method: 'setIssuer(address,bool)',
      extra: { issuer, allowed },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommand: vault-status (read-only)
// ---------------------------------------------------------------------------

async function handleVaultStatus(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const rpc = createAtlanticRpc(config);

  try {
    const [
      blockNumHex,
      vaultRaw,
      pausedRaw,
      ownerRaw,
      operatorRaw,
      globalMaxFeeRaw,
      supportsSponsorRaw,
      supports165Raw,
      supportsInvalidRaw,
      domainSepRaw,
      refRuleRaw,
      contractBalHex,
      delayRaw,
    ] = (await Promise.all([
      rpc.call('eth_blockNumber', []),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('paused', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('owner', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('operator', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('globalMaxFeePerGas', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        {
          to: sponsor,
          data: sponsorIface.encodeFunctionData('supportsInterface', [WILLPAY_SELECTOR]),
        },
        'latest',
      ]),
      rpc.call('eth_call', [
        {
          to: sponsor,
          data: sponsorIface.encodeFunctionData('supportsInterface', [ERC165_INTERFACE_ID]),
        },
        'latest',
      ]),
      rpc.call('eth_call', [
        {
          to: sponsor,
          data: sponsorIface.encodeFunctionData('supportsInterface', [INVALID_INTERFACE_ID]),
        },
        'latest',
      ]),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('DOMAIN_SEPARATOR', []) },
        'latest',
      ]),
      rpc.call('eth_call', [
        {
          to: sponsor,
          data: sponsorIface.encodeFunctionData('getRule', [
            config.contracts.referenceApp,
            config.policyDefaults.referenceAppRunSelector,
          ]),
        },
        'latest',
      ]),
      rpc.call('eth_getBalance', [sponsor, 'latest']),
      rpc
        .call('eth_call', [
          {
            to: config.contracts.sponsorRegistry,
            data: registryIface.encodeFunctionData('getWithdrawDelayBlocks', []),
          },
          'latest',
        ])
        .catch(() => null),
    ])) as [
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string | null,
    ];

    const currentBlock = BigInt(blockNumHex);
    const vault = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);
    const lockedWei = BigInt(vault[0]);
    const maxGasPriceWei = BigInt(vault[1]);
    const pendingExitWei = BigInt(vault[2]);
    const exitReadyBlock = BigInt(vault[3]);

    const paused = Boolean(sponsorIface.decodeFunctionResult('paused', pausedRaw)[0]);
    const owner = String(sponsorIface.decodeFunctionResult('owner', ownerRaw)[0]);
    const operator = String(sponsorIface.decodeFunctionResult('operator', operatorRaw)[0]);
    const globalMaxFeePerGas = BigInt(
      sponsorIface.decodeFunctionResult('globalMaxFeePerGas', globalMaxFeeRaw)[0],
    );
    const supportsISponsor = Boolean(
      sponsorIface.decodeFunctionResult('supportsInterface', supportsSponsorRaw)[0],
    );
    const supportsIERC165 = Boolean(
      sponsorIface.decodeFunctionResult('supportsInterface', supports165Raw)[0],
    );
    const supportsInvalid = Boolean(
      sponsorIface.decodeFunctionResult('supportsInterface', supportsInvalidRaw)[0],
    );
    const domainSeparator = String(
      sponsorIface.decodeFunctionResult('DOMAIN_SEPARATOR', domainSepRaw)[0],
    );

    const decodedRefRule = sponsorIface.decodeFunctionResult('getRule', refRuleRaw);
    const rule = decodedRefRule[0];
    const checks = decodedRefRule[1] as Array<{
      word: bigint;
      op: bigint;
      a: bigint;
      b: bigint;
    }>;

    const withdrawDelayBlocks =
      delayRaw && delayRaw !== '0x'
        ? BigInt(registryIface.decodeFunctionResult('getWithdrawDelayBlocks', delayRaw)[0])
        : null;

    console.log(
      jsonOut({
        action: 'vault-status',
        sponsor,
        currentBlock,
        paused,
        owner,
        operator,
        globalMaxFeePerGasWei: globalMaxFeePerGas,
        globalMaxFeePerGasGwei: ethers.formatUnits(globalMaxFeePerGas, 'gwei'),
        domainSeparator,
        contractNativeBalancePros: ethers.formatEther(BigInt(contractBalHex)),
        supportsInterface: {
          ISponsor_0x1e0cf379: supportsISponsor,
          IERC165_0x01ffc9a7: supportsIERC165,
          invalid_0xffffffff: supportsInvalid,
        },
        vault: {
          lockedWei,
          lockedPros: ethers.formatEther(lockedWei),
          maxGasPriceWei,
          maxGasPriceGwei: ethers.formatUnits(maxGasPriceWei, 'gwei'),
          pendingExitWei,
          pendingExitPros: ethers.formatEther(pendingExitWei),
          exitReadyBlock,
          exitClaimableNow: pendingExitWei > 0n && currentBlock >= exitReadyBlock,
          registryWithdrawDelayBlocks: withdrawDelayBlocks,
        },
        referenceAppRunRule: {
          target: config.contracts.referenceApp,
          selector: config.policyDefaults.referenceAppRunSelector,
          enabled: Boolean(rule.enabled),
          authMode: Number(rule.authMode),
          authModeName: AUTH_MODE_NAMES[Number(rule.authMode)] ?? 'Unknown',
          maxGas: BigInt(rule.maxGas),
          maxFeePerGas: BigInt(rule.maxFeePerGas),
          minDataLen: Number(rule.minDataLen),
          maxDataLen: Number(rule.maxDataLen),
          checks: checks.map((c) => ({
            word: Number(c.word),
            op: Number(c.op),
            opName: OP_NAMES[Number(c.op)] ?? 'Unknown',
            a: BigInt(c.a),
            b: BigInt(c.b),
          })),
        },
      }),
    );
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Subcommands: request-exit / claim-exit / sweep
// ---------------------------------------------------------------------------

async function handleRequestExit(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('requestVaultExit', []);

  const rpc = createAtlanticRpc(config);
  try {
    const vaultRaw = (await rpc.call('eth_call', [
      { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
      'latest',
    ])) as string;
    const v = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'request-exit',
      method: 'requestVaultExit()',
      extra: {
        lockedPros: ethers.formatEther(BigInt(v[0])),
        warning: 'Requesting a full vault exit halts sponsorship immediately while the exit is pending.',
      },
    });
  } finally {
    rpc.destroy();
  }
}

async function handleClaimExit(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('claimVaultExit', []);

  const rpc = createAtlanticRpc(config);
  try {
    const [blockHex, vaultRaw] = (await Promise.all([
      rpc.call('eth_blockNumber', []),
      rpc.call('eth_call', [
        { to: sponsor, data: sponsorIface.encodeFunctionData('vaultStatus', []) },
        'latest',
      ]),
    ])) as [string, string];

    const currentBlock = BigInt(blockHex);
    const v = sponsorIface.decodeFunctionResult('vaultStatus', vaultRaw);
    const pendingExitWei = BigInt(v[2]);
    const exitReadyBlock = BigInt(v[3]);
    const blocksRemaining = exitReadyBlock > currentBlock ? exitReadyBlock - currentBlock : 0n;

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'claim-exit',
      method: 'claimVaultExit()',
      extra: {
        currentBlock,
        pendingExitPros: ethers.formatEther(pendingExitWei),
        exitReadyBlock,
        blocksRemaining,
        readyNow: pendingExitWei > 0n && blocksRemaining === 0n,
      },
    });
  } finally {
    rpc.destroy();
  }
}

async function handleSweep(
  config: AtlanticConfig,
  flags: Record<string, string | boolean>,
): Promise<void> {
  const sponsor = requireSponsorAddress(config, flags);
  const owner = loadWalletFromEnv('PRIVATE_KEY_DEPLOYER');
  const recipient = ethers.getAddress(getStr(flags, 'to') ?? owner.address);
  const broadcast = hasFlag(flags, 'broadcast');
  const data = sponsorIface.encodeFunctionData('sweep', [recipient]);

  const rpc = createAtlanticRpc(config);
  try {
    const balHex = (await rpc.call('eth_getBalance', [sponsor, 'latest'])) as string;
    const contractBalanceWei = BigInt(balHex);

    await simulateOrBroadcastWrite({
      rpc,
      config,
      wallet: owner,
      to: sponsor,
      data,
      broadcast,
      action: 'sweep',
      method: 'sweep(address)',
      extra: {
        recipient,
        contractBalanceWei,
        contractBalancePros: ethers.formatEther(contractBalanceWei),
      },
    });
  } finally {
    rpc.destroy();
  }
}

// ---------------------------------------------------------------------------
// Usage & Dispatch
// ---------------------------------------------------------------------------

function printUsage(): void {
  console.log(`Usage: npm run deploy -- <command> [options]

Every write command runs in DRY-RUN mode by default. Pass --broadcast to submit transactions.

Commands:
  deploy                Deploy FirewallSponsor from contracts/out artifact
                        [--registry 0x...] [--operator 0x...] [--issuer 0x...] [--global-max-fee-gwei 20] [--broadcast]
  configure-reference   Configure ReferenceApp.run(uint256) rule (n >= 1, len=36, maxGas=280000)
                        [--auth-mode budget|voucher|both] [--max-gas 280000] [--max-fee-gwei 0] [--sponsor 0x...] [--broadcast]
  grant-budgets         Idempotently grant budgets to A/B from .env (or --accounts 0x...,0x...)
                        [--pros 0.02 | --wei N] [--accounts 0x...,0x...] [--sponsor 0x...] [--broadcast]
  set-vault-cap         Call setVaultMaxGasPrice on FirewallSponsor
                        [--gwei 20] [--sponsor 0x...] [--broadcast]
  fund-lock             Call fundAndLock{value} on FirewallSponsor
                        [--pros <amount>] [--sponsor 0x...] [--broadcast]
  unpause               Call setPaused(false) (owner) [--sponsor 0x...] [--broadcast]
  pause                 Call setPaused(true) (operator/owner) [--sponsor 0x...] [--broadcast]
  set-issuer            Allow or revoke a voucher issuer [--issuer 0x...] [--allowed true|false] [--broadcast]
  vault-status          Read-only status of vault, pause, roles, ERC-165, domain & ReferenceApp rule
  request-exit          Initiate full SponsorRegistry exit (halts sponsorship) [--broadcast]
  claim-exit            Claim completed SponsorRegistry exit to owner [--broadcast]
  sweep                 Sweep native PROS from FirewallSponsor [--to 0x...] [--broadcast]`);
}

async function main(): Promise<void> {
  const { command, flags } = parseCli(process.argv.slice(2));
  if (command === 'help' || flags.help || flags.h) {
    printUsage();
    return;
  }

  const config = await loadConfig();

  switch (command) {
    case 'deploy':
      await handleDeploy(config, flags);
      break;
    case 'configure-reference':
      await handleConfigureReference(config, flags);
      break;
    case 'grant-budgets':
      await handleGrantBudgets(config, flags);
      break;
    case 'set-vault-cap':
      await handleSetVaultCap(config, flags);
      break;
    case 'fund-lock':
      await handleFundLock(config, flags);
      break;
    case 'unpause':
      await handleSetPaused(config, flags, false);
      break;
    case 'pause':
      await handleSetPaused(config, flags, true);
      break;
    case 'set-issuer':
      await handleSetIssuer(config, flags);
      break;
    case 'vault-status':
      await handleVaultStatus(config, flags);
      break;
    case 'request-exit':
      await handleRequestExit(config, flags);
      break;
    case 'claim-exit':
      await handleClaimExit(config, flags);
      break;
    case 'sweep':
      await handleSweep(config, flags);
      break;
    default:
      throw new Error(`Unknown deploy subcommand "${command}". Run with --help for usage.`);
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

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export interface SecretFinding {
  rule: string;
  severity: 'error' | 'warning';
  file: string;
  line?: number;
  message: string;
}

export interface SecretScanResult {
  ok: boolean;
  rootDir: string;
  filesScanned: number;
  gitRepo: boolean;
  envIgnored: boolean;
  findings: SecretFinding[];
}

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'out',
  'cache',
  'broadcast',
  '.secrets',
]);

const SKIP_RELATIVE_PREFIXES = [
  'contracts/out',
  'contracts/cache',
  'contracts/broadcast',
  'cli/dist',
];

const SKIP_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.pdf',
  '.zip',
  '.tar',
  '.gz',
  '.wasm',
  '.exe',
  '.dll',
  '.so',
  '.dylib',
  '.bin',
]);

const SKIP_FILENAMES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);

const SENSITIVE_EXTENSIONS = new Set(['.pem', '.key', '.p12', '.pfx', '.keystore']);

/** Public protocol/math 32-byte constants that must never be flagged as keys. */
const KNOWN_PUBLIC_HEX64 = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0',
]);

/** Well-known Anvil / Hardhat dev private keys that must never leak unannotated. */
const KNOWN_DEV_PRIVATE_KEYS = new Set([
  'ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
  '5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a',
  '7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6',
  '47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a',
  '8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba',
]);

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/;

const ENV_SECRET_ASSIGN_RE =
  /^\s*(?:export\s+)?([A-Z0-9_]*(?:PRIVATE_KEY|PRIV_KEY|SECRET_KEY|MNEMONIC|SEED_PHRASE)[A-Z0-9_]*)\s*=\s*(.+?)\s*$/;

const KEY_CONTEXT_RE =
  /(?:private[_-]?key|priv[_-]?key|secret[_-]?key|signing[_-]?key|wallet[_-]?key|deployer[_-]?key|operator[_-]?key|issuer[_-]?key|new\s+(?:ethers\.)?Wallet\s*\(|new\s+(?:ethers\.)?SigningKey\s*\(|fromPrivateKey\s*\(|vm\.addr\s*\()/i;

const HEX64_WITH_PREFIX_RE = /\b0x([0-9a-fA-F]{64})\b/g;
const BARE_HEX64_RE = /(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])/g;

const MNEMONIC_ASSIGN_RE =
  /(?:mnemonic|seed[_-]?phrase)\s*[:=]\s*['"`]([a-z]+(?:\s+[a-z]+){11,23})['"`]/i;

const EMBEDDED_RPC_KEY_RE =
  /https?:\/\/(?:[a-z0-9-]+\.)?(?:g\.alchemy\.com\/v2\/([A-Za-z0-9_-]{20,})|infura\.io\/v3\/([0-9a-fA-F]{32})|api\.zan\.top\/node\/v1\/[^\s'"`]+\/([0-9a-fA-F]{24,}))/i;

const ALLOW_TEST_MARKER_RE = /secret-scan:allow-test-vector|TEST_VECTOR_KEY/;

function toPosixRelative(rootDir: string, absPath: string): string {
  return path.relative(rootDir, absPath).split(path.sep).join('/');
}

function isTestFile(relPosixPath: string): boolean {
  return (
    relPosixPath.includes('/test/') ||
    relPosixPath.startsWith('test/') ||
    relPosixPath.endsWith('.test.ts') ||
    relPosixPath.endsWith('.spec.ts') ||
    relPosixPath.endsWith('.t.sol')
  );
}

function isPlaceholderValue(raw: string): boolean {
  const cleaned = raw.trim().replace(/^['"`]|['"`]$/g, '').trim();
  if (!cleaned) return true;
  if (cleaned.startsWith('#')) return true;
  if (/^<[^>]+>$/.test(cleaned)) return true;
  if (/^\$\{[^}]+\}$/.test(cleaned)) return true;
  if (/^(?:YOUR_|REPLACE_|CHANGE_ME|REDACTED|EXAMPLE|DUMMY|EMPTY|NONE|NULL|TBD)/i.test(cleaned)) {
    return true;
  }
  if (/^process\.env\./.test(cleaned)) return true;
  if (/^0x0{64}$/i.test(cleaned)) return true;
  if (/^x{16,}$/i.test(cleaned) || /^\*{4,}$/.test(cleaned)) return true;
  return false;
}

function isGitRepo(rootDir: string): boolean {
  try {
    const out = execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out.trim() === 'true';
  } catch {
    return false;
  }
}

function checkEnvIgnored(rootDir: string, gitAvailable: boolean): { ignored: boolean; detail: string } {
  if (gitAvailable) {
    try {
      execFileSync('git', ['check-ignore', '-q', '.env'], {
        cwd: rootDir,
        stdio: ['ignore', 'ignore', 'ignore'],
      });
      return { ignored: true, detail: 'git check-ignore confirms .env is ignored' };
    } catch {
      return { ignored: false, detail: 'git check-ignore reports .env is NOT ignored' };
    }
  }

  const gitignorePath = path.join(rootDir, '.gitignore');
  if (!fs.existsSync(gitignorePath)) {
    return { ignored: false, detail: '.gitignore file is missing' };
  }
  const lines = fs.readFileSync(gitignorePath, 'utf8').split(/\r?\n/);
  const hasRule = lines.some((line) => {
    const trimmed = line.trim();
    return trimmed === '.env' || trimmed === '/.env' || trimmed === '.env*';
  });
  return {
    ignored: hasRule,
    detail: hasRule ? '.gitignore ignores .env' : '.gitignore does not contain a .env ignore rule',
  };
}

function listGitTrackedFiles(rootDir: string): string[] {
  try {
    const out = execFileSync('git', ['ls-files', '-z'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return out
      .split('\0')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
  } catch {
    return [];
  }
}

/**
 * Loads non-empty secret values from local `.env` strictly in memory for verbatim
 * leak cross-checking against other files. Values are NEVER logged or exported.
 */
function loadLocalEnvSecretsForCrossCheck(rootDir: string): string[] {
  const envPath = path.join(rootDir, '.env');
  if (!fs.existsSync(envPath)) return [];

  const secrets: string[] = [];
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed
      .slice(eqIdx + 1)
      .trim()
      .replace(/^['"]|['"]$/g, '')
      .trim();
    if (!val || isPlaceholderValue(val)) continue;

    if (/(?:PRIVATE_KEY|PRIV_KEY|SECRET|MNEMONIC|SEED)/i.test(key) && val.length >= 16) {
      secrets.push(val.toLowerCase());
      if (val.startsWith('0x') && val.length === 66) {
        secrets.push(val.slice(2).toLowerCase());
      }
    }
  }
  return secrets;
}

function walkWorkspaceFiles(rootDir: string): string[] {
  const results: string[] = [];

  function walk(dir: string): void {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPosix = toPosixRelative(rootDir, fullPath);

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (SKIP_RELATIVE_PREFIXES.some((prefix) => relPosix === prefix || relPosix.startsWith(`${prefix}/`))) {
          continue;
        }
        walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      if (SKIP_FILENAMES.has(entry.name)) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) continue;

      results.push(fullPath);
    }
  }

  walk(rootDir);
  return results;
}

function isSensitiveEnvFilename(relPosix: string): boolean {
  const base = path.posix.basename(relPosix);
  if (base === '.env') return true;
  if (base.startsWith('.env.') && base !== '.env.example' && base !== '.env.sample') {
    return true;
  }
  return false;
}

function scanTextFile(
  absPath: string,
  relPosix: string,
  localEnvSecrets: string[],
  findings: SecretFinding[],
): void {
  let content: string;
  try {
    const stat = fs.statSync(absPath);
    if (stat.size > 2 * 1024 * 1024) return; // skip huge generated blobs > 2MB
    const buf = fs.readFileSync(absPath);
    if (buf.includes(0)) return; // binary file
    content = buf.toString('utf8');
  } catch {
    return;
  }

  // Skip scanning the scanner's own regex definitions / known-dev-key table for pattern self-triggers
  const isSelf = relPosix === 'cli/src/secret-scan.ts';
  const testFile = isTestFile(relPosix);
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? '';
    const prevLine = i > 0 ? (lines[i - 1] ?? '') : '';
    const lineNum = i + 1;
    const hasAllowMarker =
      testFile && (ALLOW_TEST_MARKER_RE.test(line) || ALLOW_TEST_MARKER_RE.test(prevLine));

    // 1. Cross-check verbatim leakage of local .env secrets into any other file
    if (localEnvSecrets.length > 0) {
      const lowerLine = line.toLowerCase();
      for (const secret of localEnvSecrets) {
        if (lowerLine.includes(secret)) {
          findings.push({
            rule: 'ENV_SECRET_LEAKED',
            severity: 'error',
            file: relPosix,
            line: lineNum,
            message: 'Verbatim secret value from local .env appears in workspace file (value redacted)',
          });
          break;
        }
      }
    }

    if (isSelf) continue;

    // 2. PEM private key block headers
    if (PEM_PRIVATE_KEY_RE.test(line)) {
      findings.push({
        rule: 'PEM_PRIVATE_KEY',
        severity: 'error',
        file: relPosix,
        line: lineNum,
        message: 'PEM private key header detected',
      });
    }

    // 3. Non-empty PRIVATE_KEY_* / MNEMONIC env assignment
    const envMatch = ENV_SECRET_ASSIGN_RE.exec(line);
    if (envMatch) {
      const varName = envMatch[1] ?? 'SECRET_VAR';
      const rawVal = envMatch[2] ?? '';
      if (!isPlaceholderValue(rawVal) && !hasAllowMarker) {
        findings.push({
          rule: 'ENV_PRIVATE_KEY_VALUE',
          severity: 'error',
          file: relPosix,
          line: lineNum,
          message: `Non-empty secret assignment to ${varName} detected (value redacted)`,
        });
      }
    }

    // 4. BIP-39 mnemonic literal assignment
    if (MNEMONIC_ASSIGN_RE.test(line) && !hasAllowMarker) {
      findings.push({
        rule: 'BIP39_MNEMONIC',
        severity: 'error',
        file: relPosix,
        line: lineNum,
        message: 'Hardcoded mnemonic / seed phrase literal detected (value redacted)',
      });
    }

    // 5. Embedded third-party RPC API keys
    const rpcMatch = EMBEDDED_RPC_KEY_RE.exec(line);
    if (rpcMatch) {
      const token = rpcMatch[1] ?? rpcMatch[2] ?? rpcMatch[3] ?? '';
      if (token && !isPlaceholderValue(token) && !hasAllowMarker) {
        findings.push({
          rule: 'EMBEDDED_RPC_API_KEY',
          severity: 'error',
          file: relPosix,
          line: lineNum,
          message: 'RPC URL with embedded API key detected (value redacted)',
        });
      }
    }

    // 6. Hardcoded 64-hex private keys in key/wallet/signer context, plus well-known dev keys
    const hasKeyContext = KEY_CONTEXT_RE.test(line);
    const seenHexOnLine = new Set<string>();

    HEX64_WITH_PREFIX_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = HEX64_WITH_PREFIX_RE.exec(line)) !== null) {
      const hex = (m[1] ?? '').toLowerCase();
      seenHexOnLine.add(hex);
      if (KNOWN_PUBLIC_HEX64.has(hex)) continue;

      if (KNOWN_DEV_PRIVATE_KEYS.has(hex) && !hasAllowMarker) {
        findings.push({
          rule: 'HARDCODED_DEV_PRIVATE_KEY',
          severity: 'error',
          file: relPosix,
          line: lineNum,
          message: 'Hardcoded well-known Anvil/Hardhat private key without test-vector annotation',
        });
        continue;
      }

      if (hasKeyContext && !hasAllowMarker) {
        findings.push({
          rule: 'HARDCODED_PRIVATE_KEY',
          severity: 'error',
          file: relPosix,
          line: lineNum,
          message: 'Hardcoded 32-byte hex literal in private key / wallet context (value redacted)',
        });
      }
    }

    if (hasKeyContext && !hasAllowMarker) {
      BARE_HEX64_RE.lastIndex = 0;
      while ((m = BARE_HEX64_RE.exec(line)) !== null) {
        const hex = (m[1] ?? '').toLowerCase();
        if (seenHexOnLine.has(hex) || KNOWN_PUBLIC_HEX64.has(hex)) continue;
        findings.push({
          rule: 'HARDCODED_PRIVATE_KEY',
          severity: 'error',
          file: relPosix,
          line: lineNum,
          message: 'Hardcoded bare 64-hex literal in private key / wallet context (value redacted)',
        });
      }
    }
  }
}

export function scanWorkspace(rootDir: string = DEFAULT_ROOT): SecretScanResult {
  const findings: SecretFinding[] = [];
  const gitAvailable = isGitRepo(rootDir);
  const envIgnoreCheck = checkEnvIgnored(rootDir, gitAvailable);

  if (!envIgnoreCheck.ignored) {
    findings.push({
      rule: 'ENV_NOT_IGNORED',
      severity: 'error',
      file: '.gitignore',
      message: envIgnoreCheck.detail,
    });
  }

  // If inside a git repository, ensure no sensitive files are tracked/staged
  if (gitAvailable) {
    const trackedFiles = listGitTrackedFiles(rootDir);
    for (const relPosix of trackedFiles) {
      if (isSensitiveEnvFilename(relPosix)) {
        findings.push({
          rule: 'GIT_TRACKED_ENV',
          severity: 'error',
          file: relPosix,
          message: 'Environment secret file is tracked by git! Run `git rm --cached` immediately.',
        });
      }
      const ext = path.posix.extname(relPosix).toLowerCase();
      if (SENSITIVE_EXTENSIONS.has(ext)) {
        findings.push({
          rule: 'GIT_TRACKED_KEY_FILE',
          severity: 'error',
          file: relPosix,
          message: `Sensitive key file (${ext}) is tracked by git`,
        });
      }
    }
  }

  const localEnvSecrets = loadLocalEnvSecretsForCrossCheck(rootDir);
  const allFiles = walkWorkspaceFiles(rootDir);
  let filesScanned = 0;

  for (const absPath of allFiles) {
    const relPosix = toPosixRelative(rootDir, absPath);
    const base = path.posix.basename(relPosix);
    const ext = path.posix.extname(relPosix).toLowerCase();

    // Local gitignored `.env` is expected on disk; never flag its contents or print them
    if (relPosix === '.env') {
      continue;
    }

    if (SENSITIVE_EXTENSIONS.has(ext)) {
      findings.push({
        rule: 'SENSITIVE_FILE_PRESENT',
        severity: 'error',
        file: relPosix,
        message: `Sensitive key material file (${ext}) found in workspace`,
      });
      continue;
    }

    if (base.startsWith('.env.') && base !== '.env.example' && base !== '.env.sample') {
      findings.push({
        rule: 'EXTRA_ENV_FILE',
        severity: 'warning',
        file: relPosix,
        message: 'Additional .env.* file present on disk; verify it is gitignored and never committed',
      });
      continue;
    }

    filesScanned += 1;
    scanTextFile(absPath, relPosix, localEnvSecrets, findings);
  }

  const hasError = findings.some((f) => f.severity === 'error');
  return {
    ok: !hasError,
    rootDir,
    filesScanned,
    gitRepo: gitAvailable,
    envIgnored: envIgnoreCheck.ignored,
    findings,
  };
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return path.resolve(entry) === path.resolve(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  const result = scanWorkspace();
  console.log(
    `[secret-scan] Scanned ${result.filesScanned} files (gitRepo=${result.gitRepo}, envIgnored=${result.envIgnored})`,
  );

  for (const f of result.findings) {
    const loc = f.line !== undefined ? `${f.file}:${f.line}` : f.file;
    const tag = f.severity === 'error' ? 'ERROR' : 'WARN';
    console.error(`  [${tag}] ${f.rule} ${loc} — ${f.message}`);
  }

  if (result.ok) {
    console.log('[secret-scan] PASS — no leaked private keys, mnemonics, or tracked .env files detected.');
    process.exit(0);
  } else {
    const errCount = result.findings.filter((f) => f.severity === 'error').length;
    console.error(`[secret-scan] FAIL — ${errCount} error(s) found.`);
    process.exit(1);
  }
}

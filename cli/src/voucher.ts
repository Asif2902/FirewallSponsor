// SPDX-License-Identifier: Apache-2.0
// Bit-exact TypeScript implementation of SPEC_FREEZE.md Sections 3 & 4:
// 158-byte packed big-endian FirewallSponsor nonce-window voucher & EIP-712 digest/signature.

import { ethers } from 'ethers';
import type { SignerWithSigningKey } from './tx53.js';

export const VOUCHER_VERSION = 0x01 as const;
export const VOUCHER_BYTE_LENGTH = 158 as const;
export const HALF_CURVE_ORDER =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

export const EIP712_DOMAIN_NAME = 'FirewallSponsor' as const;
export const EIP712_DOMAIN_VERSION = '1' as const;

export const EIP712_DOMAIN_TYPEHASH = ethers.keccak256(
  ethers.toUtf8Bytes(
    'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)',
  ),
);

export const VOUCHER_TYPE_STRING =
  'Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)' as const;

export const VOUCHER_TYPEHASH = ethers.keccak256(ethers.toUtf8Bytes(VOUCHER_TYPE_STRING));

const MAX_UINT32 = (1n << 32n) - 1n;
const MAX_UINT64 = (1n << 64n) - 1n;
const MAX_UINT128 = (1n << 128n) - 1n;

const abiCoder = ethers.AbiCoder.defaultAbiCoder();

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface VoucherPayload {
  nonceFrom: bigint | number;
  nonceUntil: bigint | number;
  epoch: number | bigint;
  maxGasLimit: bigint | number;
  maxFeePerGas: bigint | number;
  budgetWei: bigint | number;
  dataHash?: string;
}

export interface VoucherSignContext {
  chainId: bigint | number;
  verifyingContract: string;
  sender: string;
  target: string;
  selector: string;
}

export interface VoucherSignature {
  r: string;
  s: string;
  v: 27 | 28;
}

export interface DecodedVoucher {
  version: number;
  nonceFrom: bigint;
  nonceUntil: bigint;
  epoch: number;
  maxGasLimit: bigint;
  maxFeePerGas: bigint;
  budgetWei: bigint;
  dataHash: string;
  r: string;
  s: string;
  v: 27 | 28;
}

export interface SignedVoucher {
  payerData: string;
  voucherId: string;
  digest: string;
  domainSeparator: string;
  issuer: string;
  r: string;
  s: string;
  v: 27 | 28;
  voucher: DecodedVoucher;
}

// ---------------------------------------------------------------------------
// Internal Validation & Big-Endian Packing Helpers
// ---------------------------------------------------------------------------

interface NormalizedPayload {
  nonceFrom: bigint;
  nonceUntil: bigint;
  epoch: number;
  maxGasLimit: bigint;
  maxFeePerGas: bigint;
  budgetWei: bigint;
  dataHash: string;
}

function assertUintRange(value: bigint | number, max: bigint, label: string): bigint {
  const n = BigInt(value);
  if (n < 0n || n > max) {
    throw new Error(`${label} out of range [0, ${max.toString()}]: got ${n.toString()}`);
  }
  return n;
}

function normalizeBytes32(hex: string, label: string): string {
  const bytes = ethers.getBytes(hex);
  if (bytes.length !== 32) {
    throw new Error(`${label} must be exactly 32 bytes, got ${bytes.length}`);
  }
  return ethers.hexlify(bytes);
}

function normalizeSelector(selector: string): string {
  const bytes = ethers.getBytes(selector);
  if (bytes.length !== 4) {
    throw new Error(`selector must be exactly 4 bytes, got ${bytes.length}`);
  }
  return ethers.hexlify(bytes);
}

function normalizePayload(payload: VoucherPayload): NormalizedPayload {
  const nonceFrom = assertUintRange(payload.nonceFrom, MAX_UINT64, 'nonceFrom');
  const nonceUntil = assertUintRange(payload.nonceUntil, MAX_UINT64, 'nonceUntil');
  const epochBig = assertUintRange(payload.epoch, MAX_UINT32, 'epoch');
  const maxGasLimit = assertUintRange(payload.maxGasLimit, MAX_UINT64, 'maxGasLimit');
  const maxFeePerGas = assertUintRange(payload.maxFeePerGas, MAX_UINT128, 'maxFeePerGas');
  const budgetWei = assertUintRange(payload.budgetWei, MAX_UINT128, 'budgetWei');
  const dataHash = normalizeBytes32(payload.dataHash ?? ethers.ZeroHash, 'dataHash');

  return {
    nonceFrom,
    nonceUntil,
    epoch: Number(epochBig),
    maxGasLimit,
    maxFeePerGas,
    budgetWei,
    dataHash,
  };
}

function validateSignature(sig: { r: string; s: string; v: number }): VoucherSignature {
  const r = normalizeBytes32(sig.r, 'r');
  const s = normalizeBytes32(sig.s, 's');
  const rBig = BigInt(r);
  const sBig = BigInt(s);

  if (rBig === 0n) {
    throw new Error('Invalid voucher signature: r must be non-zero');
  }
  if (sBig === 0n || sBig > HALF_CURVE_ORDER) {
    throw new Error(
      `Invalid voucher signature: s must satisfy 0 < s <= HALF_CURVE_ORDER (${HALF_CURVE_ORDER.toString(16)})`,
    );
  }
  if (sig.v !== 27 && sig.v !== 28) {
    throw new Error(`Invalid voucher signature: v must be 27 or 28, got ${sig.v}`);
  }

  return { r, s, v: sig.v };
}

function writeUintBE(buf: Uint8Array, offset: number, byteLen: number, value: bigint): void {
  let v = value;
  for (let i = byteLen - 1; i >= 0; i--) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function readUintBE(buf: Uint8Array, offset: number, byteLen: number): bigint {
  let v = 0n;
  for (let i = 0; i < byteLen; i++) {
    v = (v << 8n) | BigInt(buf[offset + i]!);
  }
  return v;
}

// ---------------------------------------------------------------------------
// EIP-712 Domain & Digest
// ---------------------------------------------------------------------------

/**
 * Computes the EIP-712 domain separator matching FirewallSponsor.DOMAIN_SEPARATOR():
 *   keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, keccak256("FirewallSponsor"), keccak256("1"), chainId, verifyingContract))
 */
export function computeDomainSeparator(chainId: bigint | number, verifyingContract: string): string {
  const chainIdBig = BigInt(chainId);
  if (chainIdBig < 0n) {
    throw new Error(`chainId must be non-negative: ${chainId}`);
  }
  const contractAddr = ethers.getAddress(verifyingContract);
  const nameHash = ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN_NAME));
  const versionHash = ethers.keccak256(ethers.toUtf8Bytes(EIP712_DOMAIN_VERSION));

  return ethers.keccak256(
    abiCoder.encode(
      ['bytes32', 'bytes32', 'bytes32', 'uint256', 'address'],
      [EIP712_DOMAIN_TYPEHASH, nameHash, versionHash, chainIdBig, contractAddr],
    ),
  );
}

/**
 * Computes the EIP-712 struct hash matching Solidity `abi.encode(VOUCHER_TYPEHASH, ...)`.
 * Note: `bytes4 selector` is right-padded with 28 zero bytes in ABI encoding, matching both
 * Solidity `abi.encode` and EIP-712 atomic fixed-bytes encoding.
 */
export function computeVoucherStructHash(
  ctx: Pick<VoucherSignContext, 'sender' | 'target' | 'selector'>,
  payload: VoucherPayload,
): string {
  const sender = ethers.getAddress(ctx.sender);
  const target = ethers.getAddress(ctx.target);
  const selector = normalizeSelector(ctx.selector);
  const p = normalizePayload(payload);

  return ethers.keccak256(
    abiCoder.encode(
      [
        'bytes32',
        'address',
        'address',
        'bytes4',
        'bytes32',
        'uint64',
        'uint64',
        'uint32',
        'uint64',
        'uint128',
        'uint128',
      ],
      [
        VOUCHER_TYPEHASH,
        sender,
        target,
        selector,
        p.dataHash,
        p.nonceFrom,
        p.nonceUntil,
        p.epoch,
        p.maxGasLimit,
        p.maxFeePerGas,
        p.budgetWei,
      ],
    ),
  );
}

/**
 * Computes the EIP-712 voucher digest (which also serves as the on-chain `voucherId`):
 *   keccak256("\x19\x01" || domainSeparator || structHash)
 */
export function computeVoucherDigest(ctx: VoucherSignContext, payload: VoucherPayload): string {
  const domainSeparator = computeDomainSeparator(ctx.chainId, ctx.verifyingContract);
  const structHash = computeVoucherStructHash(ctx, payload);
  return ethers.keccak256(ethers.concat(['0x1901', domainSeparator, structHash]));
}

// ---------------------------------------------------------------------------
// 158-byte Packed Binary Encoder / Decoder
// ---------------------------------------------------------------------------

/**
 * Encodes a voucher payload + low-s ECDSA signature into the frozen 158-byte big-endian layout.
 * Accepts either `(payload, sig)` or a single `DecodedVoucher` object.
 */
export function encodePackedVoucher(
  payload: VoucherPayload | DecodedVoucher,
  sig?: { r: string; s: string; v: number },
): string {
  const p = normalizePayload(payload);
  const sigInput =
    sig ??
    ('r' in payload && 's' in payload && 'v' in payload
      ? { r: payload.r, s: payload.s, v: payload.v }
      : null);

  if (!sigInput) {
    throw new Error('Voucher signature { r, s, v } is required for encodePackedVoucher');
  }

  if ('version' in payload && payload.version !== VOUCHER_VERSION) {
    throw new Error(
      `Invalid voucher version: expected 0x01, got 0x${payload.version.toString(16).padStart(2, '0')}`,
    );
  }

  const validSig = validateSignature(sigInput);

  const buf = new Uint8Array(VOUCHER_BYTE_LENGTH);
  buf[0] = VOUCHER_VERSION;                                    // [0]       uint8   version
  writeUintBE(buf, 1, 8, p.nonceFrom);                         // [1..8]    uint64  nonceFrom
  writeUintBE(buf, 9, 8, p.nonceUntil);                        // [9..16]   uint64  nonceUntil
  writeUintBE(buf, 17, 4, BigInt(p.epoch));                    // [17..20]  uint32  epoch
  writeUintBE(buf, 21, 8, p.maxGasLimit);                      // [21..28]  uint64  maxGasLimit
  writeUintBE(buf, 29, 16, p.maxFeePerGas);                    // [29..44]  uint128 maxFeePerGas
  writeUintBE(buf, 45, 16, p.budgetWei);                       // [45..60]  uint128 budgetWei
  buf.set(ethers.getBytes(p.dataHash), 61);                    // [61..92]  bytes32 dataHash
  buf.set(ethers.getBytes(validSig.r), 93);                    // [93..124] bytes32 r
  buf.set(ethers.getBytes(validSig.s), 125);                   // [125..156] bytes32 s
  buf[157] = validSig.v;                                       // [157]     uint8   v

  return ethers.hexlify(buf);
}

/**
 * Decodes and validates a 158-byte packed big-endian voucher (`payerData`).
 * Enforces version === 0x01, r != 0, 0 < s <= HALF_CURVE_ORDER, and v in {27, 28}.
 */
export function decodePackedVoucher(payerData: ethers.BytesLike): DecodedVoucher {
  const buf = ethers.getBytes(payerData);
  if (buf.length !== VOUCHER_BYTE_LENGTH) {
    throw new Error(
      `Invalid packed voucher length: expected ${VOUCHER_BYTE_LENGTH} bytes, got ${buf.length}`,
    );
  }

  const version = buf[0]!;
  if (version !== VOUCHER_VERSION) {
    throw new Error(
      `Unsupported voucher version: expected 0x01, got 0x${version.toString(16).padStart(2, '0')}`,
    );
  }

  const nonceFrom = readUintBE(buf, 1, 8);
  const nonceUntil = readUintBE(buf, 9, 8);
  const epoch = Number(readUintBE(buf, 17, 4));
  const maxGasLimit = readUintBE(buf, 21, 8);
  const maxFeePerGas = readUintBE(buf, 29, 16);
  const budgetWei = readUintBE(buf, 45, 16);
  const dataHash = ethers.hexlify(buf.slice(61, 93));
  const rRaw = ethers.hexlify(buf.slice(93, 125));
  const sRaw = ethers.hexlify(buf.slice(125, 157));
  const vRaw = buf[157]!;

  const validSig = validateSignature({ r: rRaw, s: sRaw, v: vRaw });

  return {
    version,
    nonceFrom,
    nonceUntil,
    epoch,
    maxGasLimit,
    maxFeePerGas,
    budgetWei,
    dataHash,
    r: validSig.r,
    s: validSig.s,
    v: validSig.v,
  };
}

// ---------------------------------------------------------------------------
// Signing & Recovery
// ---------------------------------------------------------------------------

/**
 * Signs a FirewallSponsor voucher using `issuerWallet` and packs it into the 158-byte `payerData`.
 */
export function signVoucher(
  issuerWallet: SignerWithSigningKey,
  ctx: VoucherSignContext,
  payload: VoucherPayload,
): SignedVoucher {
  const p = normalizePayload(payload);
  const domainSeparator = computeDomainSeparator(ctx.chainId, ctx.verifyingContract);
  const digest = computeVoucherDigest(ctx, p);
  const sig = ethers.Signature.from(issuerWallet.signingKey.sign(digest));

  const validSig = validateSignature({
    r: sig.r,
    s: sig.s,
    v: sig.v,
  });

  const payerData = encodePackedVoucher(p, validSig);
  const voucher: DecodedVoucher = {
    version: VOUCHER_VERSION,
    nonceFrom: p.nonceFrom,
    nonceUntil: p.nonceUntil,
    epoch: p.epoch,
    maxGasLimit: p.maxGasLimit,
    maxFeePerGas: p.maxFeePerGas,
    budgetWei: p.budgetWei,
    dataHash: p.dataHash,
    r: validSig.r,
    s: validSig.s,
    v: validSig.v,
  };

  const recovered = ethers.recoverAddress(digest, {
    r: validSig.r,
    s: validSig.s,
    v: validSig.v,
  });
  const expectedIssuer = ethers.getAddress(issuerWallet.address);
  if (recovered !== expectedIssuer) {
    throw new Error(`Voucher self-check failed: recovered ${recovered} != issuer ${expectedIssuer}`);
  }

  return {
    payerData,
    voucherId: digest,
    digest,
    domainSeparator,
    issuer: expectedIssuer,
    r: validSig.r,
    s: validSig.s,
    v: validSig.v,
    voucher,
  };
}

/**
 * Recovers the voucher issuer address from `ctx` and either raw 158-byte `payerData` or a `DecodedVoucher`.
 * Enforces version === 0x01, low-s (<= HALF_CURVE_ORDER), and v in {27, 28}.
 */
export function recoverVoucherIssuer(
  ctx: VoucherSignContext,
  payerDataOrDecoded: ethers.BytesLike | DecodedVoucher,
): string {
  const decoded: DecodedVoucher =
    typeof payerDataOrDecoded === 'object' &&
    payerDataOrDecoded !== null &&
    'nonceFrom' in payerDataOrDecoded &&
    !(payerDataOrDecoded instanceof Uint8Array)
      ? (() => {
          if (payerDataOrDecoded.version !== VOUCHER_VERSION) {
            throw new Error(
              `Unsupported voucher version: expected 0x01, got 0x${payerDataOrDecoded.version.toString(16).padStart(2, '0')}`,
            );
          }
          const validSig = validateSignature({
            r: payerDataOrDecoded.r,
            s: payerDataOrDecoded.s,
            v: payerDataOrDecoded.v,
          });
          return { ...payerDataOrDecoded, ...validSig };
        })()
      : decodePackedVoucher(payerDataOrDecoded);

  const digest = computeVoucherDigest(ctx, decoded);
  return ethers.recoverAddress(digest, {
    r: decoded.r,
    s: decoded.s,
    v: decoded.v,
  });
}

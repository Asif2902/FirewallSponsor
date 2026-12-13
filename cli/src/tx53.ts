// SPDX-License-Identifier: Apache-2.0
// Derived from PharosNetwork / pharos-sponsored-tx-challenge-starter-kit (Apache-2.0).
// Pharos Type 0x53 Sponsored Transaction canonical RLP encoder, signer, and decoder.

import { ethers } from 'ethers';

export const TX_TYPE = 0x53 as const;

export const WILLPAY_SIGNATURE =
  'willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))';

export const WILLPAY_SELECTOR = '0x1e0cf379' as const;

export interface AccessListEntry {
  address: string;
  storageKeys?: readonly string[];
}

export interface SponsoredTxInput {
  chainId: bigint | number;
  nonce: bigint | number;
  maxPriorityFeePerGas: bigint | number;
  maxFeePerGas: bigint | number;
  gasLimit: bigint | number;
  to?: string | null;
  value?: bigint | number;
  data?: ethers.BytesLike;
  accessList?: readonly AccessListEntry[];
  payer: string;
  payerData?: ethers.BytesLike;
}

export interface SignedSponsoredTx {
  raw: string;
  hash: string;
  sender: string;
  payer: string;
  payerData: string;
  digest: string;
  yParity: 0 | 1;
  r: string;
  s: string;
}

export interface DecodedSponsoredTx {
  type: '0x53';
  hash: string;
  digest: string;
  chainId: bigint;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: string | null;
  value: bigint;
  data: string;
  accessList: Array<{ address: string; storageKeys: string[] }>;
  payer: string;
  payerData: string;
  yParity: 0 | 1;
  r: string;
  s: string;
  rRlp: string;
  sRlp: string;
  sender: string;
  upfrontMaxCostWei: bigint;
}

export interface SignerWithSigningKey {
  readonly address: string;
  readonly signingKey: ethers.SigningKey;
}

/**
 * Encodes a non-negative integer into minimal canonical RLP quantity hex.
 * - `0` encodes as `'0x'` (empty byte string).
 * - Non-zero values encode with NO leading `0x00` bytes.
 */
export function rlpUint(value: bigint | number | string): string {
  const n = BigInt(value);
  if (n < 0n) {
    throw new Error(`Negative value cannot be RLP-encoded: ${value}`);
  }
  if (n === 0n) {
    return '0x';
  }
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) {
    hex = `0${hex}`;
  }
  return `0x${hex}`;
}

/**
 * Encodes an ECDSA scalar (`r` or `s`) as a minimal RLP integer.
 * Strips all leading zero bytes (`0x00...`) so the Pharos node never rejects
 * canonical RLP decoding (~1 in 128 signatures starts with `0x00`).
 */
export function rlpSignatureScalar(hex32: string): string {
  return rlpUint(BigInt(hex32));
}

function rlpAddress(address: string | null | undefined): string {
  if (address === null || address === undefined || address === '') {
    return '0x';
  }
  return ethers.getAddress(address).toLowerCase();
}

function rlpAccessList(accessList?: readonly AccessListEntry[]): Array<[string, string[]]> {
  return (accessList ?? []).map(({ address, storageKeys }) => [
    rlpAddress(address),
    (storageKeys ?? []).map((key) => ethers.hexlify(ethers.zeroPadValue(key, 32))),
  ]);
}

function decodeCanonicalRlpUint(field: unknown, label: string): bigint {
  if (typeof field !== 'string' || !field.startsWith('0x')) {
    throw new Error(`Expected hex string for RLP integer "${label}"`);
  }
  if (field === '0x') {
    return 0n;
  }
  if (field.length >= 4 && field.slice(2, 4) === '00') {
    throw new Error(`Non-canonical leading zero byte in RLP integer "${label}": ${field}`);
  }
  return BigInt(field);
}

function decodeRlpHexString(field: unknown, label: string): string {
  if (typeof field !== 'string' || !field.startsWith('0x')) {
    throw new Error(`Expected hex string for RLP field "${label}"`);
  }
  return field;
}

function decodeRlpAccessList(field: unknown): Array<{ address: string; storageKeys: string[] }> {
  if (!Array.isArray(field)) {
    throw new Error('Expected array for RLP accessList');
  }
  return field.map((entry, idx) => {
    if (!Array.isArray(entry) || entry.length !== 2) {
      throw new Error(`Invalid accessList entry at index ${idx}`);
    }
    const addrHex = decodeRlpHexString(entry[0], `accessList[${idx}].address`);
    const keysRaw = entry[1];
    if (!Array.isArray(keysRaw)) {
      throw new Error(`Invalid storageKeys at accessList[${idx}]`);
    }
    const storageKeys = keysRaw.map((k, kIdx) => {
      const keyHex = decodeRlpHexString(k, `accessList[${idx}].storageKeys[${kIdx}]`);
      if (ethers.getBytes(keyHex).length !== 32) {
        throw new Error(`Storage key at accessList[${idx}][${kIdx}] must be 32 bytes`);
      }
      return keyHex;
    });
    return {
      address: ethers.getAddress(addrHex),
      storageKeys,
    };
  });
}

/**
 * Computes the canonical Pharos 0x53 sender signing digest:
 *   keccak256(0x53 || RLP([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
 *                          gasLimit, to, value, data, accessList, payer, payerData]))
 */
export function senderDigest(tx: SponsoredTxInput, payerDataBytes?: ethers.BytesLike): string {
  const payerData = payerDataBytes !== undefined ? payerDataBytes : (tx.payerData ?? '0x');
  const payload = ethers.encodeRlp([
    rlpUint(tx.chainId),
    rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas),
    rlpUint(tx.maxFeePerGas),
    rlpUint(tx.gasLimit),
    rlpAddress(tx.to),
    rlpUint(tx.value ?? 0n),
    ethers.hexlify(tx.data ?? '0x'),
    rlpAccessList(tx.accessList),
    rlpAddress(tx.payer),
    ethers.hexlify(payerData),
  ]);
  return ethers.keccak256(ethers.concat([new Uint8Array([TX_TYPE]), payload]));
}

/**
 * Offline-signs a Pharos type 0x53 sponsored transaction for a contract payer.
 * Only the sender signs the envelope; payer authorization runs on-chain via ISponsor.willPay.
 */
export function signSponsoredTransaction(
  senderWallet: SignerWithSigningKey,
  tx: SponsoredTxInput,
): SignedSponsoredTx {
  if (!tx.payer) {
    throw new Error('Contract payer address is required for 0x53 transaction');
  }
  const payer = ethers.getAddress(tx.payer);
  if (payer === ethers.ZeroAddress) {
    throw new Error('payer must not be the zero address');
  }

  const filled: SponsoredTxInput = {
    ...tx,
    value: tx.value ?? 0n,
    data: tx.data ?? '0x',
    accessList: tx.accessList ?? [],
    payer,
    payerData: tx.payerData ?? '0x',
  };

  const payerData = ethers.getBytes(filled.payerData ?? '0x');
  const digest = senderDigest(filled, payerData);
  const sig = ethers.Signature.from(senderWallet.signingKey.sign(digest));
  const yParity: 0 | 1 = sig.yParity === 1 ? 1 : 0;

  const rawBytes = ethers.concat([
    new Uint8Array([TX_TYPE]),
    ethers.encodeRlp([
      rlpUint(filled.chainId),
      rlpUint(filled.nonce),
      rlpUint(filled.maxPriorityFeePerGas),
      rlpUint(filled.maxFeePerGas),
      rlpUint(filled.gasLimit),
      rlpAddress(filled.to),
      rlpUint(filled.value ?? 0n),
      ethers.hexlify(filled.data ?? '0x'),
      rlpAccessList(filled.accessList),
      rlpAddress(payer),
      ethers.hexlify(payerData),
      rlpUint(yParity),
      rlpSignatureScalar(sig.r),
      rlpSignatureScalar(sig.s),
    ]),
  ]);

  return {
    raw: ethers.hexlify(rawBytes),
    hash: ethers.keccak256(rawBytes),
    sender: ethers.getAddress(senderWallet.address),
    payer,
    payerData: ethers.hexlify(payerData),
    digest,
    yParity,
    r: sig.r,
    s: sig.s,
  };
}

/**
 * Decodes a signed raw 0x53 hex envelope, enforces canonical RLP integer rules,
 * and recovers the cryptographic sender address.
 */
export function decodeSponsoredTransaction(rawHex: ethers.BytesLike): DecodedSponsoredTx {
  const bytes = ethers.getBytes(rawHex);
  if (bytes.length < 2 || bytes[0] !== TX_TYPE) {
    const prefix = bytes[0] !== undefined ? `0x${bytes[0].toString(16).padStart(2, '0')}` : 'empty';
    throw new Error(`Expected type 0x53 prefix, got ${prefix}`);
  }

  const decoded = ethers.decodeRlp(ethers.hexlify(bytes.slice(1)));
  if (!Array.isArray(decoded) || decoded.length !== 14) {
    const count = Array.isArray(decoded) ? decoded.length : 'non-list';
    throw new Error(`Expected 14 RLP fields in 0x53 envelope, got ${count}`);
  }

  const chainId = decodeCanonicalRlpUint(decoded[0], 'chainId');
  const nonce = decodeCanonicalRlpUint(decoded[1], 'nonce');
  const maxPriorityFeePerGas = decodeCanonicalRlpUint(decoded[2], 'maxPriorityFeePerGas');
  const maxFeePerGas = decodeCanonicalRlpUint(decoded[3], 'maxFeePerGas');
  const gasLimit = decodeCanonicalRlpUint(decoded[4], 'gasLimit');
  const toHex = decodeRlpHexString(decoded[5], 'to');
  const value = decodeCanonicalRlpUint(decoded[6], 'value');
  const data = decodeRlpHexString(decoded[7], 'data');
  const accessList = decodeRlpAccessList(decoded[8]);
  const payerHex = decodeRlpHexString(decoded[9], 'payer');
  const payerData = decodeRlpHexString(decoded[10], 'payerData');
  const yParityBig = decodeCanonicalRlpUint(decoded[11], 'yParity');
  const rRlp = decodeRlpHexString(decoded[12], 'r');
  const sRlp = decodeRlpHexString(decoded[13], 's');

  // Enforce canonical RLP scalar checks (no leading 0x00 bytes on r or s).
  decodeCanonicalRlpUint(rRlp, 'r');
  decodeCanonicalRlpUint(sRlp, 's');

  if (yParityBig !== 0n && yParityBig !== 1n) {
    throw new Error(`Invalid yParity in 0x53 envelope: expected 0 or 1, got ${yParityBig.toString()}`);
  }
  const yParity: 0 | 1 = yParityBig === 1n ? 1 : 0;

  const to = toHex === '0x' ? null : ethers.getAddress(toHex);
  const payer = ethers.getAddress(payerHex);
  if (payer === ethers.ZeroAddress) {
    throw new Error('Decoded 0x53 envelope has zero payer address');
  }

  const digest = ethers.keccak256(
    ethers.concat([new Uint8Array([TX_TYPE]), ethers.encodeRlp(decoded.slice(0, 11))]),
  );

  const r = ethers.zeroPadValue(rRlp === '0x' ? '0x00' : rRlp, 32);
  const s = ethers.zeroPadValue(sRlp === '0x' ? '0x00' : sRlp, 32);
  const sender = ethers.recoverAddress(digest, { r, s, yParity });

  return {
    type: '0x53',
    hash: ethers.keccak256(bytes),
    digest,
    chainId,
    nonce,
    maxPriorityFeePerGas,
    maxFeePerGas,
    gasLimit,
    to,
    value,
    data,
    accessList,
    payer,
    payerData,
    yParity,
    r,
    s,
    rRlp,
    sRlp,
    sender,
    upfrontMaxCostWei: gasLimit * maxFeePerGas,
  };
}

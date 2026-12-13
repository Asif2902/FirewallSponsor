// SPDX-License-Identifier: Apache-2.0
// Unit tests for 158-byte FirewallSponsor vouchers & EIP-712 Solidity/ethers equivalence.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import {
  VOUCHER_VERSION,
  VOUCHER_BYTE_LENGTH,
  HALF_CURVE_ORDER,
  EIP712_DOMAIN_NAME,
  EIP712_DOMAIN_VERSION,
  VOUCHER_TYPEHASH,
  computeDomainSeparator,
  computeVoucherStructHash,
  computeVoucherDigest,
  signVoucher,
  encodePackedVoucher,
  decodePackedVoucher,
  recoverVoucherIssuer,
  type VoucherPayload,
  type VoucherSignContext,
} from '../src/voucher.js';

const SECP256K1_N =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

// Documented Foundry/Anvil default test key #0 (TEST ONLY — never use with real funds).
// secret-scan:allow-test-vector
const TEST_VECTOR_KEY_ISSUER = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

// Fixed deterministic test vector parameters (matches Solidity cross-check vector).
const VECTOR_CHAIN_ID = 688689n;
const VECTOR_SPONSOR = '0x1111111111111111111111111111111111111111';
const VECTOR_SENDER = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const VECTOR_TARGET = '0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983';
const VECTOR_SELECTOR = '0xa444f5e9'; // ReferenceApp.run(uint256)

describe('FirewallSponsor 158-byte Voucher & EIP-712 (voucher.ts)', () => {
  const issuerWallet = new ethers.Wallet(TEST_VECTOR_KEY_ISSUER);

  const baseCtx: VoucherSignContext = {
    chainId: VECTOR_CHAIN_ID,
    verifyingContract: VECTOR_SPONSOR,
    sender: VECTOR_SENDER,
    target: VECTOR_TARGET,
    selector: VECTOR_SELECTOR,
  };

  const basePayload: VoucherPayload = {
    nonceFrom: 10n,
    nonceUntil: 29n,
    epoch: 2,
    maxGasLimit: 280_000n,
    maxFeePerGas: 20_000_000_000n, // 20 gwei
    budgetWei: 20_000_000_000_000_000n, // 0.02 PROS
    dataHash: ethers.ZeroHash,
  };

  it('enforces frozen constants', () => {
    assert.equal(VOUCHER_VERSION, 0x01);
    assert.equal(VOUCHER_BYTE_LENGTH, 158);
    assert.equal(
      HALF_CURVE_ORDER,
      0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n,
    );
    assert.equal(
      VOUCHER_TYPEHASH,
      ethers.keccak256(
        ethers.toUtf8Bytes(
          'Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)',
        ),
      ),
    );
  });

  it('matches ethers.TypedDataEncoder.hash bit-for-bit for both wildcard and exact dataHash', () => {
    const domain = {
      name: EIP712_DOMAIN_NAME,
      version: EIP712_DOMAIN_VERSION,
      chainId: VECTOR_CHAIN_ID,
      verifyingContract: VECTOR_SPONSOR,
    };

    const types = {
      Voucher: [
        { name: 'sender', type: 'address' },
        { name: 'target', type: 'address' },
        { name: 'selector', type: 'bytes4' },
        { name: 'dataHash', type: 'bytes32' },
        { name: 'nonceFrom', type: 'uint64' },
        { name: 'nonceUntil', type: 'uint64' },
        { name: 'epoch', type: 'uint32' },
        { name: 'maxGasLimit', type: 'uint64' },
        { name: 'maxFeePerGas', type: 'uint128' },
        { name: 'budgetWei', type: 'uint128' },
      ],
    };

    const manualDomain = computeDomainSeparator(VECTOR_CHAIN_ID, VECTOR_SPONSOR);
    const typedDataDomain = ethers.TypedDataEncoder.hashDomain(domain);
    assert.equal(manualDomain, typedDataDomain, 'domainSeparator must match TypedDataEncoder.hashDomain');

    for (const dataHash of [
      ethers.ZeroHash,
      ethers.keccak256('0xa444f5e90000000000000000000000000000000000000000000000000000000000000007'),
    ]) {
      const payload: VoucherPayload = { ...basePayload, dataHash };
      const manualDigest = computeVoucherDigest(baseCtx, payload);
      const typedDataDigest = ethers.TypedDataEncoder.hash(domain, types, {
        sender: baseCtx.sender,
        target: baseCtx.target,
        selector: baseCtx.selector,
        dataHash,
        nonceFrom: payload.nonceFrom,
        nonceUntil: payload.nonceUntil,
        epoch: payload.epoch,
        maxGasLimit: payload.maxGasLimit,
        maxFeePerGas: payload.maxFeePerGas,
        budgetWei: payload.budgetWei,
      });

      assert.equal(
        manualDigest,
        typedDataDigest,
        `Manual AbiCoder EIP-712 digest must exactly match TypedDataEncoder.hash (dataHash=${dataHash})`,
      );
    }
  });

  it('packs & unpacks exact 158-byte big-endian layout and verifies every byte offset', () => {
    const exactDataHash = ethers.keccak256(
      '0xa444f5e9000000000000000000000000000000000000000000000000000000000000002a',
    );
    const payload: VoucherPayload = {
      nonceFrom: 0x0102030405060708n,
      nonceUntil: 0x1112131415161718n,
      epoch: 0x21222324,
      maxGasLimit: 0x3132333435363738n,
      maxFeePerGas: 0x4142434445464748494a4b4c4d4e4f50n,
      budgetWei: 0x5152535455565758595a5b5c5d5e5f60n,
      dataHash: exactDataHash,
    };

    const signed = signVoucher(issuerWallet, baseCtx, payload);
    const bytes = ethers.getBytes(signed.payerData);
    assert.equal(bytes.length, 158);

    // Byte-by-byte offset verification matching SPEC_FREEZE.md Section 3
    assert.equal(bytes[0], 0x01, 'offset 0: version');
    assert.equal(ethers.hexlify(bytes.slice(1, 9)), '0x0102030405060708', 'offset 1..8: nonceFrom');
    assert.equal(ethers.hexlify(bytes.slice(9, 17)), '0x1112131415161718', 'offset 9..16: nonceUntil');
    assert.equal(ethers.hexlify(bytes.slice(17, 21)), '0x21222324', 'offset 17..20: epoch');
    assert.equal(ethers.hexlify(bytes.slice(21, 29)), '0x3132333435363738', 'offset 21..28: maxGasLimit');
    assert.equal(
      ethers.hexlify(bytes.slice(29, 45)),
      '0x4142434445464748494a4b4c4d4e4f50',
      'offset 29..44: maxFeePerGas',
    );
    assert.equal(
      ethers.hexlify(bytes.slice(45, 61)),
      '0x5152535455565758595a5b5c5d5e5f60',
      'offset 45..60: budgetWei',
    );
    assert.equal(ethers.hexlify(bytes.slice(61, 93)), exactDataHash, 'offset 61..92: dataHash');
    assert.equal(ethers.hexlify(bytes.slice(93, 125)), signed.r, 'offset 93..124: r');
    assert.equal(ethers.hexlify(bytes.slice(125, 157)), signed.s, 'offset 125..156: s');
    assert.equal(bytes[157], signed.v, 'offset 157: v');

    const decoded = decodePackedVoucher(signed.payerData);
    assert.equal(decoded.version, 1);
    assert.equal(decoded.nonceFrom, payload.nonceFrom);
    assert.equal(decoded.nonceUntil, payload.nonceUntil);
    assert.equal(decoded.epoch, payload.epoch);
    assert.equal(decoded.maxGasLimit, payload.maxGasLimit);
    assert.equal(decoded.maxFeePerGas, payload.maxFeePerGas);
    assert.equal(decoded.budgetWei, payload.budgetWei);
    assert.equal(decoded.dataHash, exactDataHash);
    assert.equal(decoded.r, signed.r);
    assert.equal(decoded.s, signed.s);
    assert.equal(decoded.v, signed.v);

    // Re-encode from DecodedVoucher directly
    const reencoded = encodePackedVoucher(decoded);
    assert.equal(reencoded, signed.payerData);

    // Issuer recovery from both bytes and decoded struct
    assert.equal(recoverVoucherIssuer(baseCtx, signed.payerData), issuerWallet.address);
    assert.equal(recoverVoucherIssuer(baseCtx, decoded), issuerWallet.address);
  });

  it('recovers a different signer if sender, target, selector, chainId, or verifyingContract differ', () => {
    const signed = signVoucher(issuerWallet, baseCtx, basePayload);
    assert.equal(recoverVoucherIssuer(baseCtx, signed.payerData), issuerWallet.address);

    const wrongSender = recoverVoucherIssuer(
      { ...baseCtx, sender: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' },
      signed.payerData,
    );
    assert.notEqual(wrongSender, issuerWallet.address);

    const wrongTarget = recoverVoucherIssuer(
      { ...baseCtx, target: '0x90F79bf6EB2c4f870365E785982E1f101E93b906' },
      signed.payerData,
    );
    assert.notEqual(wrongTarget, issuerWallet.address);

    const wrongSelector = recoverVoucherIssuer(
      { ...baseCtx, selector: '0x5c36b186' }, // ping() instead of run(uint256)
      signed.payerData,
    );
    assert.notEqual(wrongSelector, issuerWallet.address);

    const wrongChain = recoverVoucherIssuer(
      { ...baseCtx, chainId: 1n },
      signed.payerData,
    );
    assert.notEqual(wrongChain, issuerWallet.address);

    const wrongSponsor = recoverVoucherIssuer(
      { ...baseCtx, verifyingContract: '0x2222222222222222222222222222222222222222' },
      signed.payerData,
    );
    assert.notEqual(wrongSponsor, issuerWallet.address);
  });

  it('rejects high-s malleable signatures, bad v, bad version, and bad lengths', () => {
    const signed = signVoucher(issuerWallet, baseCtx, basePayload);
    const highS = ethers.toBeHex(SECP256K1_N - BigInt(signed.s), 32);
    const flippedV: 27 | 28 = signed.v === 27 ? 28 : 27;

    assert.ok(BigInt(highS) > HALF_CURVE_ORDER, 'highS must exceed HALF_CURVE_ORDER');

    // encodePackedVoucher rejects high-s
    assert.throws(
      () => encodePackedVoucher(basePayload, { r: signed.r, s: highS, v: flippedV }),
      /HALF_CURVE_ORDER/,
    );

    // decodePackedVoucher rejects high-s patched into raw bytes
    const rawHighS = ethers.getBytes(signed.payerData);
    rawHighS.set(ethers.getBytes(highS), 125);
    rawHighS[157] = flippedV;
    assert.throws(() => decodePackedVoucher(rawHighS), /HALF_CURVE_ORDER/);
    assert.throws(() => recoverVoucherIssuer(baseCtx, rawHighS), /HALF_CURVE_ORDER/);

    // Reject r == 0 and s == 0
    assert.throws(
      () => encodePackedVoucher(basePayload, { r: ethers.ZeroHash, s: signed.s, v: signed.v }),
      /r must be non-zero/,
    );
    assert.throws(
      () => encodePackedVoucher(basePayload, { r: signed.r, s: ethers.ZeroHash, v: signed.v }),
      /HALF_CURVE_ORDER/,
    );

    // Reject bad v (0, 1, 26, 29)
    for (const badV of [0, 1, 26, 29]) {
      assert.throws(
        () => encodePackedVoucher(basePayload, { r: signed.r, s: signed.s, v: badV }),
        /v must be 27 or 28/,
      );
      const rawBadV = ethers.getBytes(signed.payerData);
      rawBadV[157] = badV;
      assert.throws(() => decodePackedVoucher(rawBadV), /v must be 27 or 28/);
    }

    // Reject bad version (0x00, 0x02)
    for (const badVer of [0x00, 0x02, 0xff]) {
      const rawBadVer = ethers.getBytes(signed.payerData);
      rawBadVer[0] = badVer;
      assert.throws(() => decodePackedVoucher(rawBadVer), /Unsupported voucher version/);
    }

    // Reject wrong lengths (0, 157, 159)
    assert.throws(() => decodePackedVoucher('0x'), /expected 158 bytes/);
    assert.throws(() => decodePackedVoucher(new Uint8Array(157)), /expected 158 bytes/);
    assert.throws(() => decodePackedVoucher(new Uint8Array(159)), /expected 158 bytes/);

    // Reject integer overflows
    assert.throws(
      () => computeVoucherDigest(baseCtx, { ...basePayload, epoch: 0x1_0000_0000 }),
      /epoch out of range/,
    );
    assert.throws(
      () => computeVoucherDigest(baseCtx, { ...basePayload, nonceFrom: 1n << 64n }),
      /nonceFrom out of range/,
    );
    assert.throws(
      () => computeVoucherDigest(baseCtx, { ...basePayload, budgetWei: 1n << 128n }),
      /budgetWei out of range/,
    );
  });

  it('produces a deterministic cross-language EIP-712 Solidity test vector', () => {
    const vectorCtx: VoucherSignContext = {
      chainId: 688689n,
      verifyingContract: '0x1111111111111111111111111111111111111111',
      sender: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
      target: '0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983',
      selector: '0xa444f5e9',
    };
    const vectorPayload: VoucherPayload = {
      nonceFrom: 0n,
      nonceUntil: 19n,
      epoch: 0,
      maxGasLimit: 280_000n,
      maxFeePerGas: 20_000_000_000n,
      budgetWei: 20_000_000_000_000_000n,
      dataHash: ethers.ZeroHash,
    };

    const domainSeparator = computeDomainSeparator(vectorCtx.chainId, vectorCtx.verifyingContract);
    const structHash = computeVoucherStructHash(vectorCtx, vectorPayload);
    const signed = signVoucher(issuerWallet, vectorCtx, vectorPayload);

    assert.equal(signed.issuer, '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266');
    assert.equal(signed.digest, computeVoucherDigest(vectorCtx, vectorPayload));
    assert.equal(ethers.getBytes(signed.payerData).length, 158);
    assert.equal(recoverVoucherIssuer(vectorCtx, signed.payerData), signed.issuer);

    console.log(
      '[EIP-712 Solidity Cross-Check Vector]',
      JSON.stringify(
        {
          issuer: signed.issuer,
          chainId: vectorCtx.chainId.toString(),
          verifyingContract: vectorCtx.verifyingContract,
          sender: vectorCtx.sender,
          target: vectorCtx.target,
          selector: vectorCtx.selector,
          nonceFrom: vectorPayload.nonceFrom.toString(),
          nonceUntil: vectorPayload.nonceUntil.toString(),
          epoch: vectorPayload.epoch,
          maxGasLimit: vectorPayload.maxGasLimit.toString(),
          maxFeePerGas: vectorPayload.maxFeePerGas.toString(),
          budgetWei: vectorPayload.budgetWei.toString(),
          dataHash: vectorPayload.dataHash,
          domainSeparator,
          structHash,
          digest: signed.digest,
          payerData: signed.payerData,
        },
        null,
        2,
      ),
    );
  });
});

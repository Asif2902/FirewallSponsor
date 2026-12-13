// SPDX-License-Identifier: Apache-2.0
// Unit tests for canonical Pharos 0x53 RLP encoding, leading-zero scalar stripping, and decoding.

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import {
  FIREWALL_SPONSOR_ABI,
  REASON_NAMES,
  AUTH_MODE_NAMES,
  OP_NAMES,
  redactSecrets,
} from '../src/config.js';
import {
  TX_TYPE,
  WILLPAY_SELECTOR,
  rlpUint,
  rlpSignatureScalar,
  senderDigest,
  signSponsoredTransaction,
  decodeSponsoredTransaction,
  type SponsoredTxInput,
} from '../src/tx53.js';

// Documented Foundry/Anvil default test key #0 (TEST ONLY — never use with real funds).
// secret-scan:allow-test-vector
const TEST_VECTOR_KEY_SENDER = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

const ATLANTIC_CHAIN_ID = 688689n;
const REFERENCE_APP = '0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983';
const CHALLENGE_SPONSOR = '0xfa219F1493D5ee63cEbC266327E40F0A299D431B';

describe('Pharos 0x53 Sponsored Transaction (tx53.ts)', () => {
  const senderWallet = new ethers.Wallet(TEST_VECTOR_KEY_SENDER);

  it('matches frozen protocol constants and IFirewallSponsor willPay selector', () => {
    assert.equal(TX_TYPE, 0x53);
    assert.equal(WILLPAY_SELECTOR, '0x1e0cf379');

    const iface = new ethers.Interface(FIREWALL_SPONSOR_ABI);
    const willPayFn = iface.getFunction('willPay');
    assert.ok(willPayFn, 'willPay must exist in FIREWALL_SPONSOR_ABI');
    assert.equal(willPayFn.selector, WILLPAY_SELECTOR);

    assert.equal(REASON_NAMES.length, 21);
    assert.equal(REASON_NAMES[0], 'Approved');
    assert.equal(REASON_NAMES[10], 'ArgRuleFailed');
    assert.equal(REASON_NAMES[20], 'SenderMismatch');
    assert.deepEqual([...AUTH_MODE_NAMES], ['BUDGET_ONLY', 'VOUCHER_ONLY', 'BUDGET_AND_VOUCHER']);
    assert.equal(OP_NAMES.length, 9);
  });

  it('encodes canonical minimal RLP unsigned integers (0 -> 0x, no leading zero bytes)', () => {
    assert.equal(rlpUint(0n), '0x');
    assert.equal(rlpUint(0), '0x');
    assert.equal(rlpUint(1n), '0x01');
    assert.equal(rlpUint(15n), '0x0f');
    assert.equal(rlpUint(16n), '0x10');
    assert.equal(rlpUint(255n), '0xff');
    assert.equal(rlpUint(256n), '0x0100');
    assert.equal(rlpUint(ATLANTIC_CHAIN_ID), '0x0a8231');

    assert.equal(
      rlpSignatureScalar('0x0000000000000000000000000000000000000000000000000000000000000001'),
      '0x01',
    );
    assert.equal(
      rlpSignatureScalar('0x00abcd0000000000000000000000000000000000000000000000000000000001'),
      '0xabcd0000000000000000000000000000000000000000000000000000000001',
    );
    assert.equal(
      rlpSignatureScalar('0x0000000000000000000000000000000000000000000000000000000000000000'),
      '0x',
    );

    assert.throws(() => rlpUint(-1n), /Negative value/);
  });

  it('roundtrips sign -> decode with sender recovery, zero tip, accessList, and 158-byte payerData', () => {
    const fakePayerData = ethers.hexlify(new Uint8Array(158).fill(0xab));
    const tx: SponsoredTxInput = {
      chainId: ATLANTIC_CHAIN_ID,
      nonce: 0n,
      maxPriorityFeePerGas: 0n,
      maxFeePerGas: ethers.parseUnits('10', 'gwei'),
      gasLimit: 220_000n,
      to: REFERENCE_APP,
      value: 0n,
      data: '0xa444f5e9000000000000000000000000000000000000000000000000000000000000002a',
      accessList: [
        {
          address: REFERENCE_APP,
          storageKeys: ['0x01'],
        },
      ],
      payer: CHALLENGE_SPONSOR,
      payerData: fakePayerData,
    };

    const digest = senderDigest(tx);
    const signed = signSponsoredTransaction(senderWallet, tx);
    assert.equal(signed.digest, digest);
    assert.equal(signed.sender, senderWallet.address);
    assert.equal(signed.payer, CHALLENGE_SPONSOR);
    assert.equal(signed.payerData, fakePayerData);
    assert.ok(signed.raw.startsWith('0x53'), 'raw envelope must start with 0x53');
    assert.ok(signed.yParity === 0 || signed.yParity === 1);

    const decoded = decodeSponsoredTransaction(signed.raw);
    assert.equal(decoded.type, '0x53');
    assert.equal(decoded.hash, signed.hash);
    assert.equal(decoded.digest, digest);
    assert.equal(decoded.chainId, ATLANTIC_CHAIN_ID);
    assert.equal(decoded.nonce, 0n);
    assert.equal(decoded.maxPriorityFeePerGas, 0n);
    assert.equal(decoded.maxFeePerGas, ethers.parseUnits('10', 'gwei'));
    assert.equal(decoded.gasLimit, 220_000n);
    assert.equal(decoded.to, REFERENCE_APP);
    assert.equal(decoded.value, 0n);
    assert.equal(decoded.data, tx.data);
    assert.equal(decoded.payer, CHALLENGE_SPONSOR);
    assert.equal(decoded.payerData, fakePayerData);
    assert.equal(decoded.sender, senderWallet.address);
    assert.equal(decoded.upfrontMaxCostWei, 220_000n * ethers.parseUnits('10', 'gwei'));
    assert.equal(decoded.accessList.length, 1);
    assert.equal(decoded.accessList[0]?.address, REFERENCE_APP);
    assert.equal(
      decoded.accessList[0]?.storageKeys[0],
      '0x0000000000000000000000000000000000000000000000000000000000000001',
    );
  });

  it('strips leading 0x00 bytes on real ECDSA r and s scalars across nonces', () => {
    let foundLeadingZeroR: bigint | null = null;
    let foundLeadingZeroS: bigint | null = null;

    for (let nonce = 0n; nonce < 3000n; nonce += 1n) {
      const signed = signSponsoredTransaction(senderWallet, {
        chainId: ATLANTIC_CHAIN_ID,
        nonce,
        maxPriorityFeePerGas: 0n,
        maxFeePerGas: 10_000_000_000n,
        gasLimit: 220_000n,
        to: REFERENCE_APP,
        value: 0n,
        data: '0xa444f5e90000000000000000000000000000000000000000000000000000000000000007',
        payer: CHALLENGE_SPONSOR,
        payerData: '0x',
      });

      const rHasLeadingZero = signed.r.startsWith('0x00');
      const sHasLeadingZero = signed.s.startsWith('0x00');

      if (rHasLeadingZero || sHasLeadingZero) {
        // Inspect the raw RLP payload directly to confirm minimal scalar encoding.
        const rawBytes = ethers.getBytes(signed.raw);
        const rlpFields = ethers.decodeRlp(ethers.hexlify(rawBytes.slice(1))) as string[];
        const rRlp = rlpFields[12]!;
        const sRlp = rlpFields[13]!;

        assert.ok(!rRlp.startsWith('0x00'), `RLP r must not start with 0x00 (nonce=${nonce})`);
        assert.ok(!sRlp.startsWith('0x00'), `RLP s must not start with 0x00 (nonce=${nonce})`);

        if (rHasLeadingZero && foundLeadingZeroR === null) {
          assert.ok(ethers.getBytes(rRlp).length < 32, 'stripped r must be < 32 bytes');
          foundLeadingZeroR = nonce;
        }
        if (sHasLeadingZero && foundLeadingZeroS === null) {
          assert.ok(ethers.getBytes(sRlp).length < 32, 'stripped s must be < 32 bytes');
          foundLeadingZeroS = nonce;
        }

        const decoded = decodeSponsoredTransaction(signed.raw);
        assert.equal(decoded.sender, senderWallet.address);
        assert.equal(decoded.r, signed.r);
        assert.equal(decoded.s, signed.s);
      }

      if (foundLeadingZeroR !== null && foundLeadingZeroS !== null) {
        break;
      }
    }

    assert.notEqual(
      foundLeadingZeroR,
      null,
      'Expected to encounter at least one real ECDSA signature with r starting with 0x00',
    );
    assert.notEqual(
      foundLeadingZeroS,
      null,
      'Expected to encounter at least one real ECDSA signature with s starting with 0x00',
    );
  });

  it('rejects malformed envelopes, non-canonical leading zero scalars, and zero payer', () => {
    assert.throws(
      () =>
        signSponsoredTransaction(senderWallet, {
          chainId: ATLANTIC_CHAIN_ID,
          nonce: 0n,
          maxPriorityFeePerGas: 0n,
          maxFeePerGas: 10_000_000_000n,
          gasLimit: 220_000n,
          to: REFERENCE_APP,
          payer: ethers.ZeroAddress,
        }),
      /zero address/i,
    );

    // Wrong tx type prefix (0x02 instead of 0x53)
    assert.throws(() => decodeSponsoredTransaction('0x02c0'), /Expected type 0x53 prefix/);

    // Craft an envelope with a non-canonical leading zero byte on r
    const nonCanonicalRaw = ethers.concat([
      new Uint8Array([TX_TYPE]),
      ethers.encodeRlp([
        rlpUint(ATLANTIC_CHAIN_ID),
        '0x',
        '0x',
        rlpUint(10_000_000_000n),
        rlpUint(220_000n),
        REFERENCE_APP.toLowerCase(),
        '0x',
        '0x',
        [],
        CHALLENGE_SPONSOR.toLowerCase(),
        '0x',
        '0x',
        '0x001234', // non-canonical leading 0x00
        '0x1234',
      ]),
    ]);
    assert.throws(
      () => decodeSponsoredTransaction(nonCanonicalRaw),
      /Non-canonical leading zero byte/,
    );
  });

  it('redacts known secrets without mangling unrelated 32-byte public hashes', () => {
    const publicHash = ethers.keccak256(ethers.toUtf8Bytes('public-tx-hash'));
    const text = `PRIVATE_KEY_DEPLOYER=${TEST_VECTOR_KEY_SENDER} tx=${publicHash}`;
    const scrubbed = redactSecrets(text);
    assert.ok(!scrubbed.includes(TEST_VECTOR_KEY_SENDER.slice(2)));
    assert.ok(scrubbed.includes(publicHash));
  });
});

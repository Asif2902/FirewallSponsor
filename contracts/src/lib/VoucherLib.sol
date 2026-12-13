// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IFirewallSponsor} from "../IFirewallSponsor.sol";

/// @title VoucherLib
/// @notice Packed 158-byte nonce-window voucher decoding, EIP-712 digest computation, and canonical secp256k1 recovery.
/// @dev Strictly conforms to SPEC_FREEZE.md Sections 3 and 4. Never reverts on malformed inputs or bad signatures.
library VoucherLib {
    uint8 internal constant VOUCHER_VERSION = 0x01;
    uint256 internal constant VOUCHER_BYTE_LENGTH = 158;

    /// @dev Half of secp256k1 curve order N for EIP-2 low-s malleability protection.
    uint256 internal constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 internal constant VOUCHER_TYPEHASH = keccak256(
        "Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)"
    );

    bytes32 internal constant NAME_HASH = keccak256("FirewallSponsor");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    /// @notice Decodes a big-endian packed 158-byte `payerData` voucher payload.
    /// @dev Byte layout:
    ///      - [0]        version      (uint8, must equal 0x01)
    ///      - [1..9)     nonceFrom    (uint64)
    ///      - [9..17)    nonceUntil   (uint64)
    ///      - [17..21)   epoch        (uint32)
    ///      - [21..29)   maxGasLimit  (uint64)
    ///      - [29..45)   maxFeePerGas (uint128)
    ///      - [45..61)   budgetWei    (uint128)
    ///      - [61..93)   dataHash     (bytes32)
    ///      - [93..125)  r            (bytes32)
    ///      - [125..157) s            (bytes32)
    ///      - [157]      v            (uint8)
    function decode(bytes calldata payerData)
        internal
        pure
        returns (bool ok, IFirewallSponsor.VoucherData memory data, bytes32 r, bytes32 s, uint8 v)
    {
        if (payerData.length != VOUCHER_BYTE_LENGTH) {
            return (false, data, bytes32(0), bytes32(0), 0);
        }
        if (uint8(payerData[0]) != VOUCHER_VERSION) {
            return (false, data, bytes32(0), bytes32(0), 0);
        }

        data = IFirewallSponsor.VoucherData({
            nonceFrom: uint64(bytes8(payerData[1:9])),
            nonceUntil: uint64(bytes8(payerData[9:17])),
            epoch: uint32(bytes4(payerData[17:21])),
            maxGasLimit: uint64(bytes8(payerData[21:29])),
            maxFeePerGas: uint128(bytes16(payerData[29:45])),
            budgetWei: uint128(bytes16(payerData[45:61])),
            dataHash: bytes32(payerData[61:93])
        });
        r = bytes32(payerData[93:125]);
        s = bytes32(payerData[125:157]);
        v = uint8(payerData[157]);
        ok = true;
    }

    /// @notice Computes the EIP-712 domain separator for `FirewallSponsor` v1 on `chainId`.
    function computeDomainSeparator(uint256 chainId, address verifyingContract) internal pure returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, chainId, verifyingContract));
    }

    /// @notice Computes the EIP-712 signing digest (also the canonical `voucherId`) for a voucher.
    function voucherDigest(
        bytes32 domainSeparator,
        address sender,
        address target,
        bytes4 selector,
        IFirewallSponsor.VoucherData memory v
    ) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                VOUCHER_TYPEHASH,
                sender,
                target,
                selector,
                v.dataHash,
                v.nonceFrom,
                v.nonceUntil,
                v.epoch,
                v.maxGasLimit,
                v.maxFeePerGas,
                v.budgetWei
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /// @notice Recovers the ECDSA signer of `digest`, enforcing canonical low-s and v in {27, 28}.
    /// @dev Returns `address(0)` on any invalid signature; never reverts.
    function recoverSigner(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        if (v != 27 && v != 28) return address(0);
        if (r == bytes32(0)) return address(0);
        if (s == bytes32(0) || uint256(s) > HALF_CURVE_ORDER) return address(0);
        return ecrecover(digest, v, r, s);
    }
}

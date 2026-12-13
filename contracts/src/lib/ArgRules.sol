// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IFirewallSponsor} from "../IFirewallSponsor.sol";

/// @title ArgRules
/// @notice Deterministic calldata argument word rule validation and evaluation for FirewallSponsor.
/// @dev Operates exclusively on static 32-byte ABI argument words at calldata offsets [4 + 32*word, 4 + 32*word + 32).
///      Never reverts on out-of-bounds calldata; returns `(false, failedIndex)` instead so `willPay` stays revert-free.
library ArgRules {
    /// @notice Validates an `ArgCheck` before persisting it in `setRule`.
    /// @dev Rejects `Op.NONE` and rejects `Op.RANGE` when `a > b`.
    function validateCheck(IFirewallSponsor.ArgCheck calldata check) internal pure returns (bool) {
        if (check.op == IFirewallSponsor.Op.NONE) return false;
        if (check.op == IFirewallSponsor.Op.RANGE && check.a > check.b) return false;
        return true;
    }

    /// @notice Evaluates a single operator against a decoded 32-byte calldata word.
    function evaluateOne(IFirewallSponsor.Op op, uint256 wordVal, uint256 a, uint256 b) internal pure returns (bool) {
        if (op == IFirewallSponsor.Op.EQ) return wordVal == a;
        if (op == IFirewallSponsor.Op.NEQ) return wordVal != a;
        if (op == IFirewallSponsor.Op.LTE) return wordVal <= a;
        if (op == IFirewallSponsor.Op.GTE) return wordVal >= a;
        if (op == IFirewallSponsor.Op.RANGE) return wordVal >= a && wordVal <= b;
        if (op == IFirewallSponsor.Op.NONZERO_ADDR) return wordVal != 0 && (wordVal >> 160) == 0;
        if (op == IFirewallSponsor.Op.BITMASK_ALL) return (wordVal & a) == a;
        if (op == IFirewallSponsor.Op.BITMASK_ANY) return (wordVal & a) != 0;
        return false;
    }

    /// @notice Evaluates all stored argument checks against call calldata `data`.
    /// @dev Gas-optimized: reads packed `(word, op)` first, bounds-checks `data.length` before loading calldata,
    ///      loads `a` only when `op != NONZERO_ADDR`, and loads `b` only when `op == RANGE`.
    /// @return ok True if every check passes; false on the first failing check.
    /// @return failedIndex Zero-based index of the first failing check (0 when `ok == true`).
    function evaluateStorage(IFirewallSponsor.ArgCheck[] storage checks, bytes calldata data)
        internal
        view
        returns (bool ok, uint8 failedIndex)
    {
        uint256 len = checks.length;
        for (uint256 i = 0; i < len;) {
            IFirewallSponsor.ArgCheck storage c = checks[i];
            uint16 wordIndex = c.word;
            IFirewallSponsor.Op op = c.op;

            uint256 offset;
            unchecked {
                // wordIndex is uint16 (max 65535), so offset + 32 <= 2,097,156 (overflow impossible).
                offset = 4 + uint256(wordIndex) * 32;
            }
            if (data.length < offset + 32) {
                // casting to 'uint8' is safe because FirewallSponsor caps ArgCheck[] length at MAX_ARG_CHECKS (8)
                // forge-lint: disable-next-line(unsafe-typecast)
                return (false, uint8(i));
            }

            uint256 wordVal;
            assembly {
                wordVal := calldataload(add(data.offset, offset))
            }

            uint256 a = 0;
            uint256 b = 0;
            if (op != IFirewallSponsor.Op.NONZERO_ADDR) {
                a = c.a;
                if (op == IFirewallSponsor.Op.RANGE) {
                    b = c.b;
                }
            }

            if (!evaluateOne(op, wordVal, a, b)) {
                // casting to 'uint8' is safe because FirewallSponsor caps ArgCheck[] length at MAX_ARG_CHECKS (8)
                // forge-lint: disable-next-line(unsafe-typecast)
                return (false, uint8(i));
            }

            unchecked {
                ++i;
            }
        }
        return (true, 0);
    }
}

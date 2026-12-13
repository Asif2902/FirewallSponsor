// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ISponsor} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {TestBase} from "./TestBase.sol";

/// @notice Property-based and differential fuzz tests for FirewallSponsor on real Pharos Atlantic fork.
contract FirewallSponsorFuzzTest is TestBase {
    function setUp() public {
        _ensureAtlanticFork();
        _initActors();
        sponsor = _deploySponsor(true);
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 100 ether);
    }

    // ---------------------------------------------------------------------
    // 1. Fuzz ReferenceApp.run(uint256 n): approved iff n >= 1
    // ---------------------------------------------------------------------

    function testFuzz_ReferenceAppRunRule(uint256 n) public {
        ISponsor.PaymentContext memory ctx = _buildRunCtx(senderA, 0, n, "");
        (IFirewallSponsor.Reason reason, uint8 failedIdx,,,) = sponsor.checkPayment(ctx);

        vm.prank(senderA);
        bool paid = sponsor.willPay(ctx);

        if (n >= 1) {
            assertEq(reason, IFirewallSponsor.Reason.Approved, "n >= 1 must be Approved");
            assertEq(uint256(failedIdx), 0, "approved failedIdx must be 0");
            assertTrue(paid, "willPay must return true for n >= 1");
        } else {
            assertEq(reason, IFirewallSponsor.Reason.ArgRuleFailed, "n == 0 must fail ArgRuleFailed");
            assertEq(uint256(failedIdx), 0, "n == 0 must fail at index 0");
            assertFalse(paid, "willPay must return false for n == 0");
        }
    }

    // ---------------------------------------------------------------------
    // 2. Fuzz all 8 ArgCheck operators against independent reference evaluator
    // ---------------------------------------------------------------------

    function _referenceEval(IFirewallSponsor.Op op, uint256 wordVal, uint256 a, uint256 b)
        internal
        pure
        returns (bool)
    {
        if (op == IFirewallSponsor.Op.EQ) return wordVal == a;
        if (op == IFirewallSponsor.Op.NEQ) return wordVal != a;
        if (op == IFirewallSponsor.Op.LTE) return wordVal <= a;
        if (op == IFirewallSponsor.Op.GTE) return wordVal >= a;
        if (op == IFirewallSponsor.Op.RANGE) return a <= wordVal && wordVal <= b;
        if (op == IFirewallSponsor.Op.NONZERO_ADDR) return wordVal != 0 && (wordVal >> 160) == 0;
        if (op == IFirewallSponsor.Op.BITMASK_ALL) return (wordVal & a) == a;
        if (op == IFirewallSponsor.Op.BITMASK_ANY) return (wordVal & a) != 0;
        return false;
    }

    function testFuzz_ArgCheck_MatchesReferenceEvaluator(uint8 opRaw, uint256 wordVal, uint256 a, uint256 b) public {
        IFirewallSponsor.Op op = IFirewallSponsor.Op((uint256(opRaw) % 8) + 1);
        if (op == IFirewallSponsor.Op.RANGE && a > b) {
            (a, b) = (b, a);
        }

        // Bias some inputs toward clean 160-bit addresses so NONZERO_ADDR hits both pass and fail paths
        if (op == IFirewallSponsor.Op.NONZERO_ADDR && (opRaw & 0x80) != 0) {
            wordVal = uint256(uint160(wordVal));
        }

        IFirewallSponsor.Rule memory rule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 36,
            maxDataLen: 36
        });
        IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
        checks[0] = IFirewallSponsor.ArgCheck({word: 0, op: op, a: a, b: b});

        vm.prank(owner);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, rule, checks);

        ISponsor.PaymentContext memory ctx = _buildRunCtx(senderA, 0, wordVal, "");
        (IFirewallSponsor.Reason reason, uint8 failedIdx,,,) = sponsor.checkPayment(ctx);
        bool expected = _referenceEval(op, wordVal, a, b);

        if (expected) {
            assertEq(reason, IFirewallSponsor.Reason.Approved, "reference evaluator passed but checkPayment declined");
        } else {
            assertEq(reason, IFirewallSponsor.Reason.ArgRuleFailed, "reference evaluator failed but checkPayment passed");
            assertEq(uint256(failedIdx), 0, "single check failure must report index 0");
        }
    }

    // ---------------------------------------------------------------------
    // 3. Fuzz Voucher Fields & Exact Bound Enforcement
    // ---------------------------------------------------------------------

    struct VoucherFuzzInput {
        uint64 nonceRaw;
        uint64 nonceFromRaw;
        uint64 windowDelta;
        uint64 gasLimitRaw;
        uint64 vMaxGasRaw;
        uint128 maxFeeRaw;
        uint128 vMaxFeeRaw;
        uint128 budgetRaw;
    }

    function testFuzz_VoucherBounds_Windowed(VoucherFuzzInput memory inp) public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);

        uint64 nonceFrom = uint64(_bound(inp.nonceFromRaw, 0, 100));
        uint64 nonceUntil = (inp.windowDelta % 5 == 0)
            ? uint64(_bound(inp.windowDelta, 0, 100)) // allows inverted windows
            : nonceFrom + uint64(_bound(inp.windowDelta, 0, 50));
        uint64 nonce = uint64(_bound(inp.nonceRaw, 0, 160));
        uint64 gasLimit = uint64(_bound(inp.gasLimitRaw, 1, DEFAULT_MAX_GAS));
        uint128 maxFee = uint128(_bound(inp.maxFeeRaw, 0, DEFAULT_GLOBAL_MAX_FEE));

        IFirewallSponsor.VoucherData memory v = IFirewallSponsor.VoucherData({
            nonceFrom: nonceFrom,
            nonceUntil: nonceUntil,
            epoch: 0,
            maxGasLimit: (inp.vMaxGasRaw % 10 == 0)
                ? 0
                : uint64(_bound(inp.vMaxGasRaw, 1, DEFAULT_MAX_GAS + 50_000)),
            maxFeePerGas: uint128(_bound(inp.vMaxFeeRaw, 0, DEFAULT_GLOBAL_MAX_FEE + 5 gwei)),
            budgetWei: (inp.budgetRaw % 10 == 0)
                ? 0
                : uint128(_bound(inp.budgetRaw, 1, uint256(DEFAULT_MAX_GAS) * uint256(DEFAULT_GLOBAL_MAX_FEE) * 2)),
            dataHash: bytes32(0)
        });
        (bytes memory pd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

        ISponsor.PaymentContext memory ctx = _buildCtx(
            senderA, nonce, gasLimit, maxFee, REFERENCE_APP, 0, abi.encodeWithSelector(RUN_SELECTOR, uint256(7)), pd
        );

        IFirewallSponsor.Reason expected;
        uint256 reserveWei = uint256(gasLimit) * uint256(maxFee);
        if (v.nonceFrom > v.nonceUntil || nonce < v.nonceFrom || nonce > v.nonceUntil) {
            expected = IFirewallSponsor.Reason.NonceOutsideWindow;
        } else if (v.maxGasLimit == 0 || v.budgetWei == 0 || gasLimit > v.maxGasLimit || maxFee > v.maxFeePerGas) {
            expected = IFirewallSponsor.Reason.VoucherLimits;
        } else if (reserveWei > uint256(v.budgetWei)) {
            expected = IFirewallSponsor.Reason.VoucherBudgetExhausted;
        } else {
            expected = IFirewallSponsor.Reason.Approved;
        }

        (IFirewallSponsor.Reason actual,,,,) = sponsor.checkPayment(ctx);
        assertEq(actual, expected, "fuzzed voucher checkPayment reason mismatch");

        vm.prank(senderA);
        bool paid = sponsor.willPay(ctx);
        assertEq(paid, expected == IFirewallSponsor.Reason.Approved, "fuzzed voucher willPay mismatch");
    }

    function testFuzz_VoucherBounds_FullUintRange(
        uint64 nonce,
        uint64 nonceFrom,
        uint64 nonceUntil,
        uint64 vMaxGasLimit,
        uint128 vMaxFeePerGas,
        uint128 vBudgetWei
    ) public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);

        IFirewallSponsor.VoucherData memory v = IFirewallSponsor.VoucherData({
            nonceFrom: nonceFrom,
            nonceUntil: nonceUntil,
            epoch: 0,
            maxGasLimit: vMaxGasLimit,
            maxFeePerGas: vMaxFeePerGas,
            budgetWei: vBudgetWei,
            dataHash: bytes32(0)
        });
        (bytes memory pd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);
        ISponsor.PaymentContext memory ctx = _buildRunCtx(senderA, nonce, 7, pd);

        uint256 reserveWei = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;
        bool shouldApprove = (nonceFrom <= nonceUntil) && (nonce >= nonceFrom) && (nonce <= nonceUntil)
            && (vMaxGasLimit >= DEFAULT_GAS_LIMIT) && (vMaxFeePerGas >= DEFAULT_MAX_FEE)
            && (uint256(vBudgetWei) >= reserveWei) && (vBudgetWei > 0);

        (IFirewallSponsor.Reason reason,,,,) = sponsor.checkPayment(ctx);
        assertEq(
            reason == IFirewallSponsor.Reason.Approved,
            shouldApprove,
            "full-range voucher approval predicate mismatch"
        );
    }

    // ---------------------------------------------------------------------
    // 4. Differential Fuzz: checkPayment(ctx) == Approved <=> willPay(ctx) == true
    // ---------------------------------------------------------------------

    struct DiffFuzzInput {
        uint8 authModeRaw;
        uint256 nRaw;
        uint64 gasLimitRaw;
        uint128 maxFeeRaw;
        uint8 valueRaw;
        uint64 nonceRaw;
        uint8 payerDataMode;
        bool pauseFlag;
    }

    struct DiffState {
        IFirewallSponsor.AuthMode mode;
        uint256 budBefore;
        uint256 vSpentBefore;
        bytes32 expectedVoucherId;
    }

    function _makeDiffCtx(DiffFuzzInput memory inp)
        internal
        view
        returns (ISponsor.PaymentContext memory ctx, bytes32 expectedVoucherId)
    {
        bytes memory pd;
        uint8 pdKind = inp.payerDataMode % 4;
        if (pdKind == 0) {
            pd = "";
        } else if (pdKind == 1) {
            pd = hex"01deadbeef";
        } else {
            IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 20, 0, 1 ether, bytes32(0));
            uint256 pk = (pdKind == 2) ? ISSUER_PK : ALT_ISSUER_PK;
            (pd, expectedVoucherId) = _signVoucher(sponsor, pk, senderA, REFERENCE_APP, RUN_SELECTOR, v);
        }

        uint256 n = (inp.nRaw % 4 == 0) ? 0 : (inp.nRaw % 1000) + 1;
        uint64 gasLimit = (inp.gasLimitRaw % 5 == 0) ? 0 : uint64(_bound(inp.gasLimitRaw, 1, DEFAULT_MAX_GAS + 50_000));
        uint256 maxFee = _bound(inp.maxFeeRaw, 0, uint256(DEFAULT_GLOBAL_MAX_FEE) + 5 gwei);
        uint256 callVal = (inp.valueRaw % 8 == 0) ? 1 : 0;
        uint64 nonce = uint64(_bound(inp.nonceRaw, 0, 30));

        ctx = _buildCtx(
            senderA, nonce, gasLimit, maxFee, REFERENCE_APP, callVal, abi.encodeWithSelector(RUN_SELECTOR, n), pd
        );
    }

    function testFuzz_Differential_CheckPaymentEqualsWillPay(DiffFuzzInput memory inp) public {
        DiffState memory st;
        st.mode = IFirewallSponsor.AuthMode(uint256(inp.authModeRaw) % 3);
        _configureReferenceAppRunRule(sponsor, st.mode);

        if (inp.pauseFlag) {
            vm.prank(operator);
            sponsor.setPaused(true);
        }

        ISponsor.PaymentContext memory ctx;
        (ctx, st.expectedVoucherId) = _makeDiffCtx(inp);

        st.budBefore = sponsor.budgetWei(senderA);
        st.vSpentBefore =
            st.expectedVoucherId == bytes32(0) ? 0 : sponsor.voucherSpent(senderA, st.expectedVoucherId);

        (IFirewallSponsor.Reason reason,, uint256 reserveWei,, bytes32 voucherId) = sponsor.checkPayment(ctx);

        vm.prank(senderA);
        bool paid = sponsor.willPay(ctx);

        assertEq(paid, reason == IFirewallSponsor.Reason.Approved, "differential mismatch between checkPayment and willPay");

        if (!paid) {
            assertEq(sponsor.budgetWei(senderA), st.budBefore, "declined willPay must not mutate budgetWei");
            if (st.expectedVoucherId != bytes32(0)) {
                assertEq(
                    sponsor.voucherSpent(senderA, st.expectedVoucherId),
                    st.vSpentBefore,
                    "declined willPay must not mutate voucherSpent"
                );
            }
        } else {
            if (st.mode != IFirewallSponsor.AuthMode.VOUCHER_ONLY) {
                assertEq(sponsor.budgetWei(senderA), st.budBefore - reserveWei, "approved must deduct exact reserveWei");
            }
            if (st.mode != IFirewallSponsor.AuthMode.BUDGET_ONLY) {
                assertEq(
                    sponsor.voucherSpent(senderA, voucherId),
                    st.vSpentBefore + reserveWei,
                    "approved must increment voucherSpent by exact reserveWei"
                );
            }
        }
    }
}

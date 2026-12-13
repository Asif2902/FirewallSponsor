// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IERC165, ISponsor, ISponsorRegistry} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {FirewallSponsor} from "../src/FirewallSponsor.sol";
import {TestBase, IReferenceApp} from "./TestBase.sol";

/// @notice Comprehensive real-fork unit & integration tests for FirewallSponsor on Pharos Atlantic (688689).
contract FirewallSponsorTest is TestBase {
    function setUp() public {
        _ensureAtlanticFork();
        _initActors();
        sponsor = _deploySponsor(true);
    }

    // ---------------------------------------------------------------------
    // 1. Constructor & ERC-165 probes
    // ---------------------------------------------------------------------

    function test_Constructor_InitialStatePausedAndConfigured() public {
        vm.prank(owner);
        FirewallSponsor fresh = new FirewallSponsor(SPONSOR_REGISTRY, operator, issuer, DEFAULT_GLOBAL_MAX_FEE);

        assertTrue(fresh.paused(), "must deploy paused");
        assertEq(fresh.owner(), owner, "owner mismatch");
        assertEq(fresh.operator(), operator, "operator mismatch");
        assertTrue(fresh.issuers(issuer), "initial issuer must be enabled");
        assertEq(uint256(fresh.globalMaxFeePerGas()), uint256(DEFAULT_GLOBAL_MAX_FEE), "global cap mismatch");
        assertTrue(fresh.DOMAIN_SEPARATOR() != bytes32(0), "domain separator must be non-zero");

        // Zero initialIssuer is allowed and leaves no issuer enabled
        vm.prank(owner);
        FirewallSponsor noIssuer = new FirewallSponsor(SPONSOR_REGISTRY, operator, address(0), DEFAULT_GLOBAL_MAX_FEE);
        assertFalse(noIssuer.issuers(address(0)), "zero address must not be issuer");
    }

    function test_Constructor_ValidationReverts() public {
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        new FirewallSponsor(address(0), operator, issuer, DEFAULT_GLOBAL_MAX_FEE);

        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        new FirewallSponsor(SPONSOR_REGISTRY, address(0), issuer, DEFAULT_GLOBAL_MAX_FEE);

        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidConfig.selector);
        new FirewallSponsor(SPONSOR_REGISTRY, operator, issuer, 0);
    }

    function test_ERC165_SupportsInterface() public view {
        assertTrue(sponsor.supportsInterface(ERC165_INTERFACE_ID), "must support ERC-165");
        assertTrue(sponsor.supportsInterface(ISPONSOR_INTERFACE_ID), "must support ISponsor");
        assertFalse(sponsor.supportsInterface(0xffffffff), "must reject 0xffffffff");
        assertFalse(sponsor.supportsInterface(0x00000000), "must reject 0x00000000");
        assertFalse(sponsor.supportsInterface(0xdeadbeef), "must reject unknown interfaceId");
    }

    // ---------------------------------------------------------------------
    // 2. Real Pharos Atlantic ReferenceApp Firewall E2E
    // ---------------------------------------------------------------------

    function test_RealReferenceApp_FirewallRunZeroDeclinedAndRunSevenApproved() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        _configureReferenceAppPingRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);

        uint256 initialBudget = 1 ether;
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), initialBudget);

        // Case A: run(0) MUST be blocked by firewall AND actually reverts on real Atlantic ReferenceApp
        {
            ISponsor.PaymentContext memory ctx0 = _buildRunCtx(senderA, 0, 0, "");
            (
                IFirewallSponsor.Reason r0,
                uint8 idx0,
                uint256 reserve0,
                bytes32 ruleKey0,
                bytes32 voucherId0
            ) = sponsor.checkPayment(ctx0);

            assertEq(r0, IFirewallSponsor.Reason.ArgRuleFailed, "run(0) must fail ArgRuleFailed");
            assertEq(uint256(idx0), 0, "run(0) must fail at arg index 0");
            assertEq(reserve0, 0, "declined reserve should be 0");
            assertEq(voucherId0, bytes32(0), "declined voucherId should be 0");
            assertEq(ruleKey0, sponsor.computeRuleKey(REFERENCE_APP, RUN_SELECTOR), "ruleKey mismatch");

            vm.prank(senderA);
            assertFalse(sponsor.willPay(ctx0), "willPay must decline run(0)");
            assertEq(sponsor.remainingBudgetWei(senderA), initialBudget, "budget must remain unchanged after decline");

            // Confirm real on-chain ReferenceApp.run(0) actually reverts (ZeroInput)
            vm.expectRevert();
            IReferenceApp(REFERENCE_APP).run(0);
        }

        // Case B: run(7) MUST be approved by firewall AND succeeds returning 7 on real Atlantic ReferenceApp
        {
            ISponsor.PaymentContext memory ctx7 = _buildRunCtx(senderA, 1, 7, "");
            uint256 expectedReserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;
            (
                IFirewallSponsor.Reason r7,
                uint8 idx7,
                uint256 reserve7,
                bytes32 ruleKey7,
                bytes32 voucherId7
            ) = sponsor.checkPayment(ctx7);

            assertEq(r7, IFirewallSponsor.Reason.Approved, "run(7) must be Approved");
            assertEq(uint256(idx7), 0, "approved failedArgIndex must be 0");
            assertEq(reserve7, expectedReserve, "reserveWei mismatch");
            assertEq(ruleKey7, sponsor.computeRuleKey(REFERENCE_APP, RUN_SELECTOR), "ruleKey7 mismatch");
            assertEq(voucherId7, bytes32(0), "BUDGET_ONLY voucherId must be 0");

            vm.prank(senderA);
            assertTrue(sponsor.willPay(ctx7), "willPay must approve run(7)");
            assertEq(
                sponsor.remainingBudgetWei(senderA),
                initialBudget - expectedReserve,
                "budget must be decremented by reserveWei"
            );

            // Execute real Atlantic ReferenceApp.run(7) directly and confirm output == 7
            uint256 runResult = IReferenceApp(REFERENCE_APP).run(7);
            assertEq(runResult, 7, "real ReferenceApp.run(7) must return 7");
        }

        // Case C: ping() approved and succeeds on real Atlantic ReferenceApp
        {
            ISponsor.PaymentContext memory ctxPing = _buildPingCtx(senderA, 2, "");
            vm.prank(senderA);
            assertTrue(sponsor.willPay(ctxPing), "willPay must approve ping()");
            assertTrue(IReferenceApp(REFERENCE_APP).ping(), "real ReferenceApp.ping() must return true");
        }
    }

    // ---------------------------------------------------------------------
    // 3. Exhaustive Reason code coverage (checkPayment + willPay == false)
    // ---------------------------------------------------------------------

    function _assertDeclined(ISponsor.PaymentContext memory ctx, IFirewallSponsor.Reason expected, string memory label)
        internal
    {
        (IFirewallSponsor.Reason reason,,,,) = sponsor.checkPayment(ctx);
        assertEq(reason, expected, label);
        vm.prank(ctx.sender);
        bool ok = sponsor.willPay(ctx);
        assertFalse(ok, "willPay must return false when checkPayment declines");
    }

    function test_Reasons_PausedWrongChainSingleCallValueShortCalldata() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 1 ether);

        // 1. Paused
        vm.prank(operator);
        sponsor.setPaused(true);
        _assertDeclined(_buildRunCtx(senderA, 0, 7, ""), IFirewallSponsor.Reason.Paused, "expected Paused");
        vm.prank(owner);
        sponsor.setPaused(false);

        // 2. WrongChain
        ISponsor.PaymentContext memory ctxWrongChain = _buildRunCtx(senderA, 0, 7, "");
        ctxWrongChain.chainId = 1;
        _assertDeclined(ctxWrongChain, IFirewallSponsor.Reason.WrongChain, "expected WrongChain");

        // 3a. NotSingleCall (0 calls)
        ISponsor.PaymentContext memory ctxZeroCalls = _buildRunCtx(senderA, 0, 7, "");
        ctxZeroCalls.calls = new ISponsor.Call[](0);
        _assertDeclined(ctxZeroCalls, IFirewallSponsor.Reason.NotSingleCall, "expected NotSingleCall (0)");

        // 3b. NotSingleCall (2 calls)
        ISponsor.PaymentContext memory ctxTwoCalls = _buildRunCtx(senderA, 0, 7, "");
        ISponsor.Call[] memory two = new ISponsor.Call[](2);
        two[0] = ISponsor.Call({to: REFERENCE_APP, value: 0, data: abi.encodeWithSelector(RUN_SELECTOR, uint256(7))});
        two[1] = ISponsor.Call({to: REFERENCE_APP, value: 0, data: abi.encodeWithSelector(PING_SELECTOR)});
        ctxTwoCalls.calls = two;
        _assertDeclined(ctxTwoCalls, IFirewallSponsor.Reason.NotSingleCall, "expected NotSingleCall (2)");

        // 4. NonZeroValue
        ISponsor.PaymentContext memory ctxVal = _buildRunCtx(senderA, 0, 7, "");
        ctxVal.calls[0].value = 1;
        _assertDeclined(ctxVal, IFirewallSponsor.Reason.NonZeroValue, "expected NonZeroValue");

        // 5a. ShortCalldata (0 bytes)
        ISponsor.PaymentContext memory ctxEmptyData = _buildRunCtx(senderA, 0, 7, "");
        ctxEmptyData.calls[0].data = "";
        _assertDeclined(ctxEmptyData, IFirewallSponsor.Reason.ShortCalldata, "expected ShortCalldata (0)");

        // 5b. ShortCalldata (3 bytes)
        ISponsor.PaymentContext memory ctx3Bytes = _buildRunCtx(senderA, 0, 7, "");
        ctx3Bytes.calls[0].data = hex"a444f5";
        _assertDeclined(ctx3Bytes, IFirewallSponsor.Reason.ShortCalldata, "expected ShortCalldata (3)");
    }

    function test_Reasons_NoRuleGasFeeLenArgBudget() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 1 ether);

        // 6. NoRule variants (wrong target, wrong selector, disabled, removed)
        {
            ISponsor.PaymentContext memory ctxWrongTarget = _buildRunCtx(senderA, 0, 7, "");
            ctxWrongTarget.calls[0].to = SPONSOR_REGISTRY;
            _assertDeclined(ctxWrongTarget, IFirewallSponsor.Reason.NoRule, "expected NoRule (wrong target)");

            _assertDeclined(_buildPingCtx(senderA, 0, ""), IFirewallSponsor.Reason.NoRule, "expected NoRule (wrong selector)");

            IFirewallSponsor.Rule memory disabledRule = IFirewallSponsor.Rule({
                enabled: false,
                authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
                maxGas: DEFAULT_MAX_GAS,
                maxFeePerGas: 0,
                minDataLen: 4,
                maxDataLen: 4
            });
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, PING_SELECTOR, disabledRule, new IFirewallSponsor.ArgCheck[](0));
            _assertDeclined(_buildPingCtx(senderA, 0, ""), IFirewallSponsor.Reason.NoRule, "expected NoRule (disabled)");

            _configureReferenceAppPingRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
            vm.prank(owner);
            sponsor.removeRule(REFERENCE_APP, PING_SELECTOR);
            _assertDeclined(_buildPingCtx(senderA, 0, ""), IFirewallSponsor.Reason.NoRule, "expected NoRule (removed)");
        }

        // 7. GasCapExceeded (gasLimit == 0 and > maxGas)
        {
            ISponsor.PaymentContext memory ctxGas0 = _buildRunCtx(senderA, 0, 7, "");
            ctxGas0.gasLimit = 0;
            _assertDeclined(ctxGas0, IFirewallSponsor.Reason.GasCapExceeded, "expected GasCapExceeded (0)");

            ISponsor.PaymentContext memory ctxGasHi = _buildRunCtx(senderA, 0, 7, "");
            ctxGasHi.gasLimit = DEFAULT_MAX_GAS + 1;
            _assertDeclined(ctxGasHi, IFirewallSponsor.Reason.GasCapExceeded, "expected GasCapExceeded (> maxGas)");

            ctxGasHi.gasLimit = DEFAULT_MAX_GAS;
            (IFirewallSponsor.Reason okGas,,,,) = sponsor.checkPayment(ctxGasHi);
            assertEq(okGas, IFirewallSponsor.Reason.Approved, "gasLimit == maxGas must pass");
        }

        // 8. FeeCapExceeded (global cap and rule-specific cap)
        {
            ISponsor.PaymentContext memory ctxFeeGlobal = _buildRunCtx(senderA, 0, 7, "");
            ctxFeeGlobal.maxFeePerGas = uint256(DEFAULT_GLOBAL_MAX_FEE) + 1;
            _assertDeclined(ctxFeeGlobal, IFirewallSponsor.Reason.FeeCapExceeded, "expected FeeCapExceeded (global)");

            ctxFeeGlobal.maxFeePerGas = DEFAULT_GLOBAL_MAX_FEE;
            (IFirewallSponsor.Reason okFeeGlobal,,,,) = sponsor.checkPayment(ctxFeeGlobal);
            assertEq(okFeeGlobal, IFirewallSponsor.Reason.Approved, "maxFee == globalMaxFee must pass");

            IFirewallSponsor.Rule memory cappedRule = IFirewallSponsor.Rule({
                enabled: true,
                authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
                maxGas: DEFAULT_MAX_GAS,
                maxFeePerGas: 5 gwei,
                minDataLen: 36,
                maxDataLen: 36
            });
            IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
            checks[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, cappedRule, checks);

            ISponsor.PaymentContext memory ctxFeeRule = _buildRunCtx(senderA, 0, 7, "");
            ctxFeeRule.maxFeePerGas = 5 gwei + 1;
            _assertDeclined(ctxFeeRule, IFirewallSponsor.Reason.FeeCapExceeded, "expected FeeCapExceeded (rule cap)");

            ctxFeeRule.maxFeePerGas = 5 gwei;
            (IFirewallSponsor.Reason okFeeRule,,,,) = sponsor.checkPayment(ctxFeeRule);
            assertEq(okFeeRule, IFirewallSponsor.Reason.Approved, "maxFee == rule.maxFeePerGas must pass");
        }

        // 9. CalldataLength (short, long, unbounded)
        {
            _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);

            ISponsor.PaymentContext memory ctxShortLen = _buildRunCtx(senderA, 0, 7, "");
            ctxShortLen.calls[0].data = abi.encodePacked(RUN_SELECTOR, bytes16(0)); // 20 bytes < 36
            _assertDeclined(ctxShortLen, IFirewallSponsor.Reason.CalldataLength, "expected CalldataLength (short)");

            ISponsor.PaymentContext memory ctxLongLen = _buildRunCtx(senderA, 0, 7, "");
            ctxLongLen.calls[0].data = abi.encodeWithSelector(RUN_SELECTOR, uint256(7), uint256(8)); // 68 bytes > 36
            _assertDeclined(ctxLongLen, IFirewallSponsor.Reason.CalldataLength, "expected CalldataLength (long)");

            IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
            checks[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
            IFirewallSponsor.Rule memory unboundedRule = IFirewallSponsor.Rule({
                enabled: true,
                authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
                maxGas: DEFAULT_MAX_GAS,
                maxFeePerGas: 0,
                minDataLen: 36,
                maxDataLen: 0
            });
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, unboundedRule, checks);
            (IFirewallSponsor.Reason okUnbounded,,,,) = sponsor.checkPayment(ctxLongLen);
            assertEq(okUnbounded, IFirewallSponsor.Reason.Approved, "maxDataLen == 0 must permit longer calldata");
        }

        // 10. ArgRuleFailed with exact failedArgIndex (multi-check rule)
        {
            IFirewallSponsor.ArgCheck[] memory multi = new IFirewallSponsor.ArgCheck[](3);
            multi[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 10, b: 0});
            multi[1] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.LTE, a: 100, b: 0});
            multi[2] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.NEQ, a: 42, b: 0});
            IFirewallSponsor.Rule memory multiRule = IFirewallSponsor.Rule({
                enabled: true,
                authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
                maxGas: DEFAULT_MAX_GAS,
                maxFeePerGas: 0,
                minDataLen: 36,
                maxDataLen: 36
            });
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, multiRule, multi);

            (IFirewallSponsor.Reason rIdx0, uint8 fIdx0,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 5, ""));
            assertEq(rIdx0, IFirewallSponsor.Reason.ArgRuleFailed, "n=5 must fail check 0");
            assertEq(uint256(fIdx0), 0, "expected failedArgIndex == 0");

            (IFirewallSponsor.Reason rIdx1, uint8 fIdx1,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 101, ""));
            assertEq(rIdx1, IFirewallSponsor.Reason.ArgRuleFailed, "n=101 must fail check 1");
            assertEq(uint256(fIdx1), 1, "expected failedArgIndex == 1");

            (IFirewallSponsor.Reason rIdx2, uint8 fIdx2,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 42, ""));
            assertEq(rIdx2, IFirewallSponsor.Reason.ArgRuleFailed, "n=42 must fail check 2");
            assertEq(uint256(fIdx2), 2, "expected failedArgIndex == 2");
        }

        // 11. NoBudget (zero budget even at 0 fee, and budget == reserveWei - 1)
        {
            _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
            ISponsor.PaymentContext memory ctxNoBudZeroFee = _buildRunCtx(senderB, 0, 7, "");
            ctxNoBudZeroFee.maxFeePerGas = 0;
            _assertDeclined(ctxNoBudZeroFee, IFirewallSponsor.Reason.NoBudget, "zero budget must fail even at 0 fee");

            uint256 reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;
            vm.prank(owner);
            sponsor.grantBudget(_addrArray(senderB), reserve - 1);
            _assertDeclined(_buildRunCtx(senderB, 0, 7, ""), IFirewallSponsor.Reason.NoBudget, "budget < reserve must fail");

            vm.prank(owner);
            sponsor.topUpBudget(keccak256("exact-1-wei"), _addrArray(senderB), 1);
            (IFirewallSponsor.Reason okExactBud,,,,) = sponsor.checkPayment(_buildRunCtx(senderB, 0, 7, ""));
            assertEq(okExactBud, IFirewallSponsor.Reason.Approved, "budget == reserve must pass");
        }
    }

    function test_Reasons_AllVoucherDeclineReasons() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);
        uint256 reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;

        // 12. VoucherMissing
        _assertDeclined(_buildRunCtx(senderA, 0, 7, ""), IFirewallSponsor.Reason.VoucherMissing, "expected VoucherMissing");

        // 13a. VoucherMalformed (wrong length: 157 and 159)
        _assertDeclined(
            _buildRunCtx(senderA, 0, 7, new bytes(157)),
            IFirewallSponsor.Reason.VoucherMalformed,
            "expected VoucherMalformed (157)"
        );
        _assertDeclined(
            _buildRunCtx(senderA, 0, 7, new bytes(159)),
            IFirewallSponsor.Reason.VoucherMalformed,
            "expected VoucherMalformed (159)"
        );

        // 13b & 14. VoucherMalformed (bad version) + VoucherEpochRevoked
        {
            IFirewallSponsor.VoucherData memory vBase = _defaultVoucher(0, 10, 0, uint128(reserve * 2), bytes32(0));
            (bytes memory validPd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vBase);
            bytes memory badVer = abi.encodePacked(validPd);
            badVer[0] = 0x02;
            _assertDeclined(
                _buildRunCtx(senderA, 0, 7, badVer),
                IFirewallSponsor.Reason.VoucherMalformed,
                "expected VoucherMalformed (ver)"
            );

            vm.prank(owner);
            sponsor.bumpSenderEpoch(senderA);
            _assertDeclined(
                _buildRunCtx(senderA, 0, 7, validPd),
                IFirewallSponsor.Reason.VoucherEpochRevoked,
                "expected VoucherEpochRevoked"
            );
        }

        // 15. NonceOutsideWindow
        {
            IFirewallSponsor.VoucherData memory vWin = _defaultVoucher(5, 10, 1, uint128(reserve * 2), bytes32(0));
            (bytes memory winPd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vWin);
            _assertDeclined(
                _buildRunCtx(senderA, 4, 7, winPd),
                IFirewallSponsor.Reason.NonceOutsideWindow,
                "expected NonceOutsideWindow (< from)"
            );
            _assertDeclined(
                _buildRunCtx(senderA, 11, 7, winPd),
                IFirewallSponsor.Reason.NonceOutsideWindow,
                "expected NonceOutsideWindow (> until)"
            );
        }

        // 16. VoucherLimits (maxGasLimit exceeded)
        {
            IFirewallSponsor.VoucherData memory vLowGas = IFirewallSponsor.VoucherData({
                nonceFrom: 0,
                nonceUntil: 10,
                epoch: 1,
                maxGasLimit: DEFAULT_GAS_LIMIT - 1,
                maxFeePerGas: DEFAULT_GLOBAL_MAX_FEE,
                budgetWei: uint128(reserve * 2),
                dataHash: bytes32(0)
            });
            (bytes memory lowGasPd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vLowGas);
            _assertDeclined(
                _buildRunCtx(senderA, 0, 7, lowGasPd),
                IFirewallSponsor.Reason.VoucherLimits,
                "expected VoucherLimits (gas)"
            );
        }

        // 17. DataHashMismatch
        {
            bytes32 expectedHash = keccak256(abi.encodeWithSelector(RUN_SELECTOR, uint256(7)));
            IFirewallSponsor.VoucherData memory vPinned = _defaultVoucher(0, 10, 1, uint128(reserve * 2), expectedHash);
            (bytes memory pinnedPd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vPinned);
            _assertDeclined(
                _buildRunCtx(senderA, 0, 8, pinnedPd),
                IFirewallSponsor.Reason.DataHashMismatch,
                "expected DataHashMismatch"
            );
        }

        // 18 & 19. BadSignature + VoucherBudgetExhausted
        {
            IFirewallSponsor.VoucherData memory vOk = _defaultVoucher(0, 10, 1, uint128(reserve), bytes32(0));
            (bytes memory badSigPd,) = _signVoucher(sponsor, ALT_ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vOk);
            _assertDeclined(
                _buildRunCtx(senderA, 0, 7, badSigPd),
                IFirewallSponsor.Reason.BadSignature,
                "expected BadSignature"
            );

            (bytes memory exactBudPd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vOk);
            vm.prank(senderA);
            assertTrue(
                sponsor.willPay(_buildRunCtx(senderA, 0, 7, exactBudPd)),
                "first call should spend exact voucher budget"
            );
            _assertDeclined(
                _buildRunCtx(senderA, 1, 7, exactBudPd),
                IFirewallSponsor.Reason.VoucherBudgetExhausted,
                "expected VoucherBudgetExhausted"
            );
        }
    }

    // ---------------------------------------------------------------------
    // 4. Every Op at exact boundaries + high-word short calldata safety
    // ---------------------------------------------------------------------

    function _setSingleArgCheckRule(uint16 word, IFirewallSponsor.Op op, uint256 a, uint256 b, uint32 minLen, uint32 maxLen)
        internal
    {
        IFirewallSponsor.Rule memory rule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: minLen,
            maxDataLen: maxLen
        });
        IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
        checks[0] = IFirewallSponsor.ArgCheck({word: word, op: op, a: a, b: b});
        vm.prank(owner);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, rule, checks);
    }

    function _checkArgWord(uint256 w) internal view returns (IFirewallSponsor.Reason) {
        (IFirewallSponsor.Reason r,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, w, ""));
        return r;
    }

    function test_ArgOps_AllOperatorsAtExactBoundaries() public {
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 10 ether);

        // EQ (100)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.EQ, 100, 0, 36, 36);
        assertEq(_checkArgWord(99), IFirewallSponsor.Reason.ArgRuleFailed, "EQ: 99 must fail");
        assertEq(_checkArgWord(100), IFirewallSponsor.Reason.Approved, "EQ: 100 must pass");
        assertEq(_checkArgWord(101), IFirewallSponsor.Reason.ArgRuleFailed, "EQ: 101 must fail");

        // NEQ (100)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.NEQ, 100, 0, 36, 36);
        assertEq(_checkArgWord(99), IFirewallSponsor.Reason.Approved, "NEQ: 99 must pass");
        assertEq(_checkArgWord(100), IFirewallSponsor.Reason.ArgRuleFailed, "NEQ: 100 must fail");
        assertEq(_checkArgWord(101), IFirewallSponsor.Reason.Approved, "NEQ: 101 must pass");

        // LTE (100)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.LTE, 100, 0, 36, 36);
        assertEq(_checkArgWord(0), IFirewallSponsor.Reason.Approved, "LTE: 0 must pass");
        assertEq(_checkArgWord(99), IFirewallSponsor.Reason.Approved, "LTE: 99 must pass");
        assertEq(_checkArgWord(100), IFirewallSponsor.Reason.Approved, "LTE: 100 must pass");
        assertEq(_checkArgWord(101), IFirewallSponsor.Reason.ArgRuleFailed, "LTE: 101 must fail");

        // GTE (100)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.GTE, 100, 0, 36, 36);
        assertEq(_checkArgWord(99), IFirewallSponsor.Reason.ArgRuleFailed, "GTE: 99 must fail");
        assertEq(_checkArgWord(100), IFirewallSponsor.Reason.Approved, "GTE: 100 must pass");
        assertEq(_checkArgWord(101), IFirewallSponsor.Reason.Approved, "GTE: 101 must pass");
        assertEq(_checkArgWord(type(uint256).max), IFirewallSponsor.Reason.Approved, "GTE: max must pass");

        // RANGE ([10, 20])
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.RANGE, 10, 20, 36, 36);
        assertEq(_checkArgWord(9), IFirewallSponsor.Reason.ArgRuleFailed, "RANGE: 9 must fail");
        assertEq(_checkArgWord(10), IFirewallSponsor.Reason.Approved, "RANGE: 10 must pass");
        assertEq(_checkArgWord(15), IFirewallSponsor.Reason.Approved, "RANGE: 15 must pass");
        assertEq(_checkArgWord(20), IFirewallSponsor.Reason.Approved, "RANGE: 20 must pass");
        assertEq(_checkArgWord(21), IFirewallSponsor.Reason.ArgRuleFailed, "RANGE: 21 must fail");

        // NONZERO_ADDR (rejects 0 AND dirty upper 96 bits!)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.NONZERO_ADDR, 0, 0, 36, 36);
        assertEq(_checkArgWord(0), IFirewallSponsor.Reason.ArgRuleFailed, "NONZERO_ADDR: 0 must fail");
        assertEq(_checkArgWord(1), IFirewallSponsor.Reason.Approved, "NONZERO_ADDR: address(1) must pass");
        assertEq(
            _checkArgWord(uint256(uint160(senderA))),
            IFirewallSponsor.Reason.Approved,
            "NONZERO_ADDR: clean address must pass"
        );
        assertEq(
            _checkArgWord(uint256(type(uint160).max)),
            IFirewallSponsor.Reason.Approved,
            "NONZERO_ADDR: max uint160 must pass"
        );
        assertEq(
            _checkArgWord((uint256(1) << 160) | uint256(uint160(senderA))),
            IFirewallSponsor.Reason.ArgRuleFailed,
            "NONZERO_ADDR: dirty bit 160 must fail"
        );
        assertEq(
            _checkArgWord(uint256(1) << 255),
            IFirewallSponsor.Reason.ArgRuleFailed,
            "NONZERO_ADDR: dirty bit 255 with zero lower bits must fail"
        );

        // BITMASK_ALL (mask = 0x05 -> bits 0 and 2)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.BITMASK_ALL, 0x05, 0, 36, 36);
        assertEq(_checkArgWord(0x00), IFirewallSponsor.Reason.ArgRuleFailed, "BITMASK_ALL: 0x00 must fail");
        assertEq(_checkArgWord(0x01), IFirewallSponsor.Reason.ArgRuleFailed, "BITMASK_ALL: 0x01 must fail");
        assertEq(_checkArgWord(0x04), IFirewallSponsor.Reason.ArgRuleFailed, "BITMASK_ALL: 0x04 must fail");
        assertEq(_checkArgWord(0x05), IFirewallSponsor.Reason.Approved, "BITMASK_ALL: 0x05 must pass");
        assertEq(_checkArgWord(0xFF), IFirewallSponsor.Reason.Approved, "BITMASK_ALL: 0xFF must pass");

        // BITMASK_ANY (mask = 0x05 -> bit 0 or bit 2)
        _setSingleArgCheckRule(0, IFirewallSponsor.Op.BITMASK_ANY, 0x05, 0, 36, 36);
        assertEq(_checkArgWord(0x00), IFirewallSponsor.Reason.ArgRuleFailed, "BITMASK_ANY: 0x00 must fail");
        assertEq(_checkArgWord(0x02), IFirewallSponsor.Reason.ArgRuleFailed, "BITMASK_ANY: 0x02 must fail");
        assertEq(_checkArgWord(0x01), IFirewallSponsor.Reason.Approved, "BITMASK_ANY: 0x01 must pass");
        assertEq(_checkArgWord(0x04), IFirewallSponsor.Reason.Approved, "BITMASK_ANY: 0x04 must pass");
        assertEq(_checkArgWord(0x05), IFirewallSponsor.Reason.Approved, "BITMASK_ANY: 0x05 must pass");

        // High word index with short calldata must return ArgRuleFailed cleanly (no revert)
        _setSingleArgCheckRule(2, IFirewallSponsor.Op.EQ, 999, 0, 36, 0);
        // Only 36 bytes (word 0 only) -> word 2 needs bytes [68, 100)
        assertEq(_checkArgWord(999), IFirewallSponsor.Reason.ArgRuleFailed, "missing word 2 must return ArgRuleFailed");

        // 100 bytes with word 2 == 999 -> Approved
        ISponsor.PaymentContext memory ctxWord2 = _buildCtx(
            senderA,
            0,
            DEFAULT_GAS_LIMIT,
            DEFAULT_MAX_FEE,
            REFERENCE_APP,
            0,
            abi.encodeWithSelector(RUN_SELECTOR, uint256(1), uint256(2), uint256(999)),
            ""
        );
        (IFirewallSponsor.Reason rWord2,,,,) = sponsor.checkPayment(ctxWord2);
        assertEq(rWord2, IFirewallSponsor.Reason.Approved, "present word 2 == 999 must pass");
    }

    // ---------------------------------------------------------------------
    // 5. All 3 AuthModes (BUDGET_ONLY, VOUCHER_ONLY, BUDGET_AND_VOUCHER)
    // ---------------------------------------------------------------------

    function test_AuthModes_BudgetOnly_VoucherOnly_BudgetAndVoucher() public {
        uint256 reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;

        // A. VOUCHER_ONLY: fresh account senderC with ZERO on-chain budget succeeds!
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);
        assertEq(sponsor.budgetWei(senderC), 0, "senderC must start with 0 on-chain budget");

        IFirewallSponsor.VoucherData memory vC = _defaultVoucher(0, 5, 0, uint128(reserve * 2), bytes32(0));
        (bytes memory pdC, bytes32 digestC) = _signVoucher(sponsor, ISSUER_PK, senderC, REFERENCE_APP, RUN_SELECTOR, vC);

        vm.prank(senderC);
        assertTrue(sponsor.willPay(_buildRunCtx(senderC, 0, 7, pdC)), "VOUCHER_ONLY must approve zero-budget sender");
        assertEq(sponsor.budgetWei(senderC), 0, "senderC on-chain budget must remain 0");
        assertEq(sponsor.voucherSpent(senderC, digestC), reserve, "voucherSpent must equal reserveWei");

        // B. BUDGET_AND_VOUCHER: requires BOTH budget and valid voucher
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_AND_VOUCHER);

        // B1. Has voucher, zero budget -> NoBudget
        _assertDeclined(
            _buildRunCtx(senderC, 1, 7, pdC),
            IFirewallSponsor.Reason.NoBudget,
            "BUDGET_AND_VOUCHER with 0 budget must fail NoBudget"
        );

        // B2. Grant budget, missing voucher -> VoucherMissing
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderC), reserve * 3);
        _assertDeclined(
            _buildRunCtx(senderC, 1, 7, ""),
            IFirewallSponsor.Reason.VoucherMissing,
            "BUDGET_AND_VOUCHER without voucher must fail VoucherMissing"
        );

        // B3. Both present -> Approved, deducts budget AND increments voucherSpent
        vm.prank(senderC);
        assertTrue(sponsor.willPay(_buildRunCtx(senderC, 1, 7, pdC)), "BUDGET_AND_VOUCHER with both must approve");
        assertEq(sponsor.budgetWei(senderC), reserve * 2, "on-chain budget must be decremented");
        assertEq(sponsor.voucherSpent(senderC, digestC), reserve * 2, "voucherSpent must accumulate");

        // C. BUDGET_ONLY: ignores payerData even if malformed
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        vm.prank(senderC);
        assertTrue(
            sponsor.willPay(_buildRunCtx(senderC, 2, 7, hex"deadbeef")),
            "BUDGET_ONLY must ignore payerData"
        );
        assertEq(sponsor.budgetWei(senderC), reserve, "BUDGET_ONLY must deduct budget");
    }

    // ---------------------------------------------------------------------
    // 6. Admin, Access Control, Idempotency & Rule Management
    // ---------------------------------------------------------------------

    function test_AccessControl_OwnerVsOperatorVsStranger() public {
        // Operator can pause...
        vm.prank(operator);
        sponsor.setPaused(true);
        assertTrue(sponsor.paused(), "operator must be able to pause");

        // ...but operator CANNOT unpause (must revert NotOwner)
        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setPaused(false);

        // Owner CAN unpause
        vm.prank(owner);
        sponsor.setPaused(false);
        assertFalse(sponsor.paused(), "owner must be able to unpause");

        // Random stranger cannot pause (reverts NotOperator)
        vm.prank(senderA);
        vm.expectRevert(IFirewallSponsor.NotOperator.selector);
        sponsor.setPaused(true);

        // Owner-only functions reject operator with NotOwner
        IFirewallSponsor.Rule memory r = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 4,
            maxDataLen: 4
        });
        IFirewallSponsor.ArgCheck[] memory empty = new IFirewallSponsor.ArgCheck[](0);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setRule(REFERENCE_APP, PING_SELECTOR, r, empty);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.removeRule(REFERENCE_APP, PING_SELECTOR);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setIssuer(altIssuer, true);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setGlobalMaxFeePerGas(30 gwei);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setOperator(senderB);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.transferOwnership(senderB);

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setVaultMaxGasPrice(20 gwei);

        vm.deal(operator, 1 ether);
        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.fundAndLock{value: 0.1 ether}();

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.requestVaultExit();

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.claimVaultExit();

        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.sweep(payable(operator));

        // Stranger cannot manage budgets or epochs
        vm.prank(senderA);
        vm.expectRevert();
        sponsor.grantBudget(_addrArray(senderA), 1 ether);

        vm.prank(senderA);
        vm.expectRevert();
        sponsor.topUpBudget(keccak256("b"), _addrArray(senderA), 1 ether);

        vm.prank(senderA);
        vm.expectRevert();
        sponsor.revokeBudget(_addrArray(senderA));

        vm.prank(senderA);
        vm.expectRevert();
        sponsor.bumpSenderEpoch(senderA);
    }

    function test_Budget_GrantIdempotency_TopUpBatchIdempotency_Revoke() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        uint256 grantAmt = 1 ether;
        uint256 reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;

        // First grant
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), grantAmt);
        assertTrue(sponsor.granted(senderA), "senderA must be marked granted");
        assertEq(sponsor.budgetWei(senderA), grantAmt, "initial budget mismatch");

        // Spend once
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, "")), "first spend must succeed");
        uint256 afterSpend = grantAmt - reserve;
        assertEq(sponsor.remainingBudgetWei(senderA), afterSpend, "budget after spend mismatch");

        // Re-granting MUST NOT restore spent quota
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), grantAmt);
        assertEq(sponsor.remainingBudgetWei(senderA), afterSpend, "re-grant must be idempotent and not restore quota");

        // topUpBudget idempotency per batchId
        bytes32 batch1 = keccak256("batch-1");
        bytes32 batch2 = keccak256("batch-2");
        vm.prank(owner);
        sponsor.topUpBudget(batch1, _addrArray2(senderA, senderB), 0.5 ether);
        assertEq(sponsor.remainingBudgetWei(senderA), afterSpend + 0.5 ether, "batch1 topup A");
        assertEq(sponsor.remainingBudgetWei(senderB), 0.5 ether, "batch1 topup B");

        // Replaying batch1 MUST be a no-op
        vm.prank(owner);
        sponsor.topUpBudget(batch1, _addrArray2(senderA, senderB), 0.5 ether);
        assertEq(sponsor.remainingBudgetWei(senderA), afterSpend + 0.5 ether, "replayed batch1 must not add A");
        assertEq(sponsor.remainingBudgetWei(senderB), 0.5 ether, "replayed batch1 must not add B");

        // Distinct batch2 adds again
        vm.prank(owner);
        sponsor.topUpBudget(batch2, _addrArray(senderA), 0.25 ether);
        assertEq(sponsor.remainingBudgetWei(senderA), afterSpend + 0.75 ether, "batch2 topup A");

        // Revoke zeroes budget
        vm.prank(owner);
        sponsor.revokeBudget(_addrArray(senderA));
        assertEq(sponsor.remainingBudgetWei(senderA), 0, "revoked budget must be 0");
    }

    function test_SetRule_ValidationOverwriteAndRemove() public {
        IFirewallSponsor.ArgCheck[] memory empty = new IFirewallSponsor.ArgCheck[](0);
        IFirewallSponsor.Rule memory validRule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 36,
            maxDataLen: 36
        });

        // Zero target -> ZeroAddress
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        sponsor.setRule(address(0), RUN_SELECTOR, validRule, empty);

        // Enabled with maxGas == 0 -> InvalidRule (use fresh struct to avoid memory aliasing)
        IFirewallSponsor.Rule memory badGas = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: 0,
            maxFeePerGas: 0,
            minDataLen: 36,
            maxDataLen: 36
        });
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidRule.selector);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, badGas, empty);

        // Enabled with minDataLen < 4 -> InvalidRule
        IFirewallSponsor.Rule memory badMinLen = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 3,
            maxDataLen: 36
        });
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidRule.selector);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, badMinLen, empty);

        // maxDataLen != 0 && maxDataLen < minDataLen -> InvalidRule
        IFirewallSponsor.Rule memory badMaxLen = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.BUDGET_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 68,
            maxDataLen: 36
        });
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidRule.selector);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, badMaxLen, empty);

        // Op.NONE -> InvalidRule
        IFirewallSponsor.ArgCheck[] memory noneCheck = new IFirewallSponsor.ArgCheck[](1);
        noneCheck[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.NONE, a: 0, b: 0});
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidRule.selector);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, noneCheck);

        // Op.RANGE with a > b -> InvalidRule
        IFirewallSponsor.ArgCheck[] memory badRange = new IFirewallSponsor.ArgCheck[](1);
        badRange[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.RANGE, a: 20, b: 10});
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidRule.selector);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, badRange);

        // Exact MAX_ARG_CHECKS (8) succeeds; MAX_ARG_CHECKS + 1 (9) reverts TooManyArgChecks
        {
            uint256 maxChecks = sponsor.MAX_ARG_CHECKS();
            IFirewallSponsor.ArgCheck[] memory atMax = new IFirewallSponsor.ArgCheck[](maxChecks);
            for (uint256 i = 0; i < maxChecks; i++) {
                atMax[i] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
            }
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, atMax);
            (, IFirewallSponsor.ArgCheck[] memory storedMax) = sponsor.getRule(REFERENCE_APP, RUN_SELECTOR);
            assertEq(storedMax.length, maxChecks, "MAX_ARG_CHECKS checks must be accepted");

            IFirewallSponsor.ArgCheck[] memory tooMany = new IFirewallSponsor.ArgCheck[](maxChecks + 1);
            for (uint256 i = 0; i < maxChecks + 1; i++) {
                tooMany[i] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
            }
            vm.prank(owner);
            vm.expectRevert(IFirewallSponsor.TooManyArgChecks.selector);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, tooMany);
        }

        // Overwrite clears previous checks
        {
            IFirewallSponsor.ArgCheck[] memory twoChecks = new IFirewallSponsor.ArgCheck[](2);
            twoChecks[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 10, b: 0});
            twoChecks[1] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.LTE, a: 20, b: 0});
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, twoChecks);

            (, IFirewallSponsor.ArgCheck[] memory stored2) = sponsor.getRule(REFERENCE_APP, RUN_SELECTOR);
            assertEq(stored2.length, 2, "must store 2 checks");

            // Overwrite with 1 check (n >= 1); previously failing n=50 must now pass
            IFirewallSponsor.ArgCheck[] memory oneCheck = new IFirewallSponsor.ArgCheck[](1);
            oneCheck[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
            vm.prank(owner);
            sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, validRule, oneCheck);

            (, IFirewallSponsor.ArgCheck[] memory stored1) = sponsor.getRule(REFERENCE_APP, RUN_SELECTOR);
            assertEq(stored1.length, 1, "overwrite must clear old check count");

            vm.prank(owner);
            sponsor.grantBudget(_addrArray(senderA), 1 ether);
            (IFirewallSponsor.Reason afterOverwrite,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 50, ""));
            assertEq(afterOverwrite, IFirewallSponsor.Reason.Approved, "old check must not linger after overwrite");
        }

        // removeRule clears rule & checks
        vm.prank(owner);
        sponsor.removeRule(REFERENCE_APP, RUN_SELECTOR);
        (IFirewallSponsor.Rule memory clearedRule, IFirewallSponsor.ArgCheck[] memory clearedChecks) =
            sponsor.getRule(REFERENCE_APP, RUN_SELECTOR);
        assertFalse(clearedRule.enabled, "removed rule must be disabled");
        assertEq(clearedChecks.length, 0, "removed rule must clear checks");
    }

    function test_Admin_SetGlobalMaxFee_SetOperator_TransferOwnership() public {
        // setGlobalMaxFeePerGas
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.InvalidConfig.selector);
        sponsor.setGlobalMaxFeePerGas(0);

        vm.prank(owner);
        sponsor.setGlobalMaxFeePerGas(50 gwei);
        assertEq(uint256(sponsor.globalMaxFeePerGas()), 50 gwei, "global cap update failed");

        // setOperator
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        sponsor.setOperator(address(0));

        vm.prank(owner);
        sponsor.setOperator(senderB);
        assertEq(sponsor.operator(), senderB, "operator update failed");

        // Old operator can no longer pause
        vm.prank(operator);
        vm.expectRevert(IFirewallSponsor.NotOperator.selector);
        sponsor.setPaused(true);

        // New operator CAN pause
        vm.prank(senderB);
        sponsor.setPaused(true);
        assertTrue(sponsor.paused(), "new operator must be able to pause");

        // transferOwnership
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        sponsor.transferOwnership(address(0));

        vm.prank(owner);
        sponsor.transferOwnership(senderC);
        assertEq(sponsor.owner(), senderC, "ownership transfer failed");

        // Old owner can no longer unpause
        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.NotOwner.selector);
        sponsor.setPaused(false);

        // New owner can unpause
        vm.prank(senderC);
        sponsor.setPaused(false);
        assertFalse(sponsor.paused(), "new owner must be able to unpause");
    }

    // ---------------------------------------------------------------------
    // 7. Real Atlantic SponsorRegistry Vault Lifecycle & Sweep Integration
    // ---------------------------------------------------------------------

    function test_RealRegistry_VaultLifecycleAndSweep() public {
        ISponsorRegistry registry = ISponsorRegistry(SPONSOR_REGISTRY);
        uint256 delayBlocks = registry.getWithdrawDelayBlocks();
        assertGt(delayBlocks, 0, "real Atlantic SponsorRegistry withdraw delay must be > 0");

        uint256 lockAmount = 2 ether;
        uint256 vaultCap = 20 gwei;
        vm.deal(owner, 5 ether);

        // 1. Set vault max gas price on real SponsorRegistry
        vm.prank(owner);
        sponsor.setVaultMaxGasPrice(vaultCap);
        assertEq(registry.maxGasPriceOf(address(sponsor)), vaultCap, "registry maxGasPriceOf mismatch");

        // 2. Fund and lock PROS in real SponsorRegistry
        vm.prank(owner);
        sponsor.fundAndLock{value: lockAmount}();
        assertEq(sponsor.lockedBalance(), lockAmount, "sponsor.lockedBalance mismatch");
        assertEq(registry.lockedBalanceOf(address(sponsor)), lockAmount, "registry.lockedBalanceOf mismatch");

        // 3. Check vaultStatus before exit
        (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock) =
            sponsor.vaultStatus();
        assertEq(lockedWei, lockAmount, "vaultStatus lockedWei mismatch");
        assertEq(maxGasPriceWei, vaultCap, "vaultStatus maxGasPriceWei mismatch");
        assertEq(pendingExitWei, 0, "pendingExitWei should be 0 before exit");
        assertEq(exitReadyBlock, 0, "exitReadyBlock should be 0 before exit");

        // 4. Request full vault exit on real SponsorRegistry
        uint256 reqBlock = block.number;
        vm.prank(owner);
        sponsor.requestVaultExit();

        (, , uint256 pendingAfter, uint256 readyAfter) = sponsor.vaultStatus();
        assertEq(pendingAfter, lockAmount, "pendingExitWei should equal lockAmount");
        assertEq(readyAfter, reqBlock + delayBlocks, "exitReadyBlock should equal reqBlock + delayBlocks");

        // 5. Premature claim must revert on real SponsorRegistry
        vm.prank(owner);
        vm.expectRevert();
        sponsor.claimVaultExit();

        // 6. Advance blocks past real withdraw delay and claim PROS back to owner
        vm.roll(reqBlock + delayBlocks);
        uint256 ownerBalBefore = owner.balance;
        vm.prank(owner);
        sponsor.claimVaultExit();

        assertEq(owner.balance, ownerBalBefore + lockAmount, "owner must receive full withdrawn PROS");
        assertEq(sponsor.lockedBalance(), 0, "lockedBalance must be 0 after claim");
        assertEq(address(sponsor).balance, 0, "sponsor contract should not retain claimed PROS");

        // 7. Sweep stray native PROS from sponsor contract
        uint256 stray = 0.75 ether;
        vm.deal(address(sponsor), stray);
        uint256 recipientBefore = senderB.balance;

        vm.prank(owner);
        vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
        sponsor.sweep(payable(address(0)));

        vm.prank(owner);
        sponsor.sweep(payable(senderB));
        assertEq(senderB.balance, recipientBefore + stray, "sweep recipient must receive stray PROS");
        assertEq(address(sponsor).balance, 0, "sponsor balance must be 0 after sweep");
    }
}

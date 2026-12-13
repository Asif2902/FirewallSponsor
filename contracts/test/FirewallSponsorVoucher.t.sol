// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ISponsor} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {VoucherLib} from "../src/lib/VoucherLib.sol";
import {TestBase} from "./TestBase.sol";

/// @notice Dedicated EIP-712 nonce-window voucher security tests on real Pharos Atlantic fork.
contract FirewallSponsorVoucherTest is TestBase {
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant VOUCHER_TYPEHASH = keccak256(
        "Voucher(address sender,address target,bytes4 selector,bytes32 dataHash,uint64 nonceFrom,uint64 nonceUntil,uint32 epoch,uint64 maxGasLimit,uint128 maxFeePerGas,uint128 budgetWei)"
    );

    uint256 private reserve;

    function setUp() public {
        _ensureAtlanticFork();
        _initActors();
        sponsor = _deploySponsor(true);
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);
        _configureReferenceAppPingRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);
        reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;
    }

    // ---------------------------------------------------------------------
    // 1. Sender, Target, and Selector Binding
    // ---------------------------------------------------------------------

    function test_Voucher_WrongSenderSpoofingRejected() public {
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdForA,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

        // Sender A succeeds
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pdForA)), "intended sender A must succeed");

        // Sender C attempting to replay A's voucher MUST fail BadSignature
        ISponsor.PaymentContext memory spoofCtx = _buildRunCtx(senderC, 0, 7, pdForA);
        (IFirewallSponsor.Reason reason,,,,) = sponsor.checkPayment(spoofCtx);
        assertEq(reason, IFirewallSponsor.Reason.BadSignature, "spoofed sender must fail BadSignature");

        vm.prank(senderC);
        assertFalse(sponsor.willPay(spoofCtx), "willPay must reject spoofed sender");
    }

    function test_Voucher_WrongTargetAndWrongSelectorRejected() public {
        // Also configure a VOUCHER_ONLY rule on real Atlantic ChallengeSponsor target with RUN_SELECTOR
        IFirewallSponsor.Rule memory altTargetRule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: IFirewallSponsor.AuthMode.VOUCHER_ONLY,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 36,
            maxDataLen: 36
        });
        IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
        checks[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
        vm.prank(owner);
        sponsor.setRule(CHALLENGE_SPONSOR, RUN_SELECTOR, altTargetRule, checks);

        IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdRunRefApp,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

        // Wrong selector (PING_SELECTOR on REFERENCE_APP) -> BadSignature
        ISponsor.PaymentContext memory wrongSelectorCtx = _buildPingCtx(senderA, 0, pdRunRefApp);
        (IFirewallSponsor.Reason rSel,,,,) = sponsor.checkPayment(wrongSelectorCtx);
        assertEq(rSel, IFirewallSponsor.Reason.BadSignature, "wrong selector must fail BadSignature");

        // Wrong target (CHALLENGE_SPONSOR with RUN_SELECTOR) -> BadSignature
        ISponsor.PaymentContext memory wrongTargetCtx = _buildCtx(
            senderA,
            0,
            DEFAULT_GAS_LIMIT,
            DEFAULT_MAX_FEE,
            CHALLENGE_SPONSOR,
            0,
            abi.encodeWithSelector(RUN_SELECTOR, uint256(7)),
            pdRunRefApp
        );
        (IFirewallSponsor.Reason rTgt,,,,) = sponsor.checkPayment(wrongTargetCtx);
        assertEq(rTgt, IFirewallSponsor.Reason.BadSignature, "wrong target must fail BadSignature");
    }

    // ---------------------------------------------------------------------
    // 2. Nonce Window Boundaries & Inverted Window
    // ---------------------------------------------------------------------

    function test_Voucher_NonceWindowBoundariesAndInvertedWindow() public {
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(10, 15, 0, uint128(reserve * 10), bytes32(0));
        (bytes memory pd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

        // nonceFrom - 1 (9) -> declined
        (IFirewallSponsor.Reason rBelow,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 9, 7, pd));
        assertEq(rBelow, IFirewallSponsor.Reason.NonceOutsideWindow, "nonceFrom - 1 must fail");

        // nonceFrom (10) -> approved
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 10, 7, pd)), "nonceFrom must pass");

        // middle (12) -> approved
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 12, 7, pd)), "middle nonce must pass");

        // nonceUntil (15) -> approved
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 15, 7, pd)), "nonceUntil must pass");

        // nonceUntil + 1 (16) -> declined
        (IFirewallSponsor.Reason rAbove,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 16, 7, pd));
        assertEq(rAbove, IFirewallSponsor.Reason.NonceOutsideWindow, "nonceUntil + 1 must fail");

        // Inverted window: nonceFrom (15) > nonceUntil (10) -> always declined
        IFirewallSponsor.VoucherData memory vInv = _defaultVoucher(15, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdInv,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vInv);

        (IFirewallSponsor.Reason rInv10,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 10, 7, pdInv));
        (IFirewallSponsor.Reason rInv12,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 12, 7, pdInv));
        (IFirewallSponsor.Reason rInv15,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 15, 7, pdInv));
        assertEq(rInv10, IFirewallSponsor.Reason.NonceOutsideWindow, "inverted window must fail at 10");
        assertEq(rInv12, IFirewallSponsor.Reason.NonceOutsideWindow, "inverted window must fail at 12");
        assertEq(rInv15, IFirewallSponsor.Reason.NonceOutsideWindow, "inverted window must fail at 15");
    }

    // ---------------------------------------------------------------------
    // 3. Epoch Revocation (Per-Sender Instant Kill Switch)
    // ---------------------------------------------------------------------

    function test_Voucher_EpochRevocationAndReissue() public {
        IFirewallSponsor.VoucherData memory v0A = _defaultVoucher(0, 20, 0, uint128(reserve * 5), bytes32(0));
        IFirewallSponsor.VoucherData memory v0B = _defaultVoucher(0, 20, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pd0A,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v0A);
        (bytes memory pd0B,) = _signVoucher(sponsor, ISSUER_PK, senderB, REFERENCE_APP, RUN_SELECTOR, v0B);

        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pd0A)), "epoch 0 voucher must pass before bump");

        // Bump senderA's epoch
        vm.prank(owner);
        sponsor.bumpSenderEpoch(senderA);
        assertEq(uint256(sponsor.senderEpoch(senderA)), 1, "senderA epoch must be 1");
        assertEq(uint256(sponsor.senderEpoch(senderB)), 0, "senderB epoch must remain 0");

        // Old epoch 0 voucher for senderA is immediately revoked
        (IFirewallSponsor.Reason rRevoked,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 1, 7, pd0A));
        assertEq(rRevoked, IFirewallSponsor.Reason.VoucherEpochRevoked, "bumped sender old voucher must fail");

        // SenderB's epoch 0 voucher is unaffected
        vm.prank(senderB);
        assertTrue(sponsor.willPay(_buildRunCtx(senderB, 0, 7, pd0B)), "senderB epoch 0 voucher must still work");

        // Newly signed voucher at epoch 1 for senderA succeeds
        IFirewallSponsor.VoucherData memory v1A = _defaultVoucher(0, 20, 1, uint128(reserve * 5), bytes32(0));
        (bytes memory pd1A,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v1A);
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 1, 7, pd1A)), "new epoch 1 voucher must pass");
    }

    // ---------------------------------------------------------------------
    // 4. Exact-Calldata Pinning (dataHash)
    // ---------------------------------------------------------------------

    function test_Voucher_DataHashExactCallPinning() public {
        bytes32 hashRun7 = keccak256(abi.encodeWithSelector(RUN_SELECTOR, uint256(7)));
        IFirewallSponsor.VoucherData memory vPinned = _defaultVoucher(0, 10, 0, uint128(reserve * 5), hashRun7);
        (bytes memory pdPinned,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vPinned);

        // Exact matching calldata run(7) -> Approved
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pdPinned)), "matching dataHash must succeed");

        // Altered argument run(8) -> DataHashMismatch (even though 8 >= 1 passes ArgCheck)
        (IFirewallSponsor.Reason rMismatch,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 1, 8, pdPinned));
        assertEq(rMismatch, IFirewallSponsor.Reason.DataHashMismatch, "altered argument must fail DataHashMismatch");

        // Wildcard dataHash == bytes32(0) permits any valid calldata
        IFirewallSponsor.VoucherData memory vWild = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdWild,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vWild);

        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 1, 8, pdWild)), "wildcard dataHash must allow run(8)");
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 2, 999, pdWild)), "wildcard dataHash must allow run(999)");
    }

    // ---------------------------------------------------------------------
    // 5. Signature Malleability, Zero r/s, Invalid v, Unknown & Removed Issuer
    // ---------------------------------------------------------------------

    function test_Voucher_SignatureMalleabilityAndFormatGuards() public {
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        bytes32 digest = sponsor.voucherDigest(senderA, REFERENCE_APP, RUN_SELECTOR, v);
        (uint8 vSig, bytes32 r, bytes32 s) = vm.sign(ISSUER_PK, digest);

        // 5a. Malleable high-s twin (recovers exact same issuer via raw ecrecover!)
        {
            bytes32 sHigh = bytes32(SECP256K1_N - uint256(s));
            uint8 vFlipped = vSig == 27 ? 28 : 27;
            assertTrue(uint256(sHigh) > HALF_CURVE_ORDER, "malleable s must exceed HALF_CURVE_ORDER");
            assertEq(ecrecover(digest, vFlipped, r, sHigh), issuer, "raw ecrecover must recover issuer for malleable twin");

            bytes memory pdHighS = _packVoucher(0x01, v, r, sHigh, vFlipped);
            (IFirewallSponsor.Reason rHighS,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdHighS));
            assertEq(rHighS, IFirewallSponsor.Reason.BadSignature, "high-s malleable signature must be rejected");
        }

        // 5b. s == HALF_CURVE_ORDER + 1 -> BadSignature
        {
            bytes memory pdBoundaryS = _packVoucher(0x01, v, r, bytes32(HALF_CURVE_ORDER + 1), vSig);
            (IFirewallSponsor.Reason rBoundS,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdBoundaryS));
            assertEq(rBoundS, IFirewallSponsor.Reason.BadSignature, "s == HALF_CURVE_ORDER + 1 must be rejected");
        }

        // 5c. s == 0 -> BadSignature
        {
            bytes memory pdZeroS = _packVoucher(0x01, v, r, bytes32(0), vSig);
            (IFirewallSponsor.Reason rZeroS,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdZeroS));
            assertEq(rZeroS, IFirewallSponsor.Reason.BadSignature, "s == 0 must be rejected");
        }

        // 5d. r == 0 -> BadSignature
        {
            bytes memory pdZeroR = _packVoucher(0x01, v, bytes32(0), s, vSig);
            (IFirewallSponsor.Reason rZeroR,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdZeroR));
            assertEq(rZeroR, IFirewallSponsor.Reason.BadSignature, "r == 0 must be rejected");
        }

        // 5e. Invalid v values (0, 1, 26, 29) -> BadSignature
        {
            uint8[4] memory badVs = [uint8(0), uint8(1), uint8(26), uint8(29)];
            for (uint256 i = 0; i < badVs.length; i++) {
                bytes memory pdBadV = _packVoucher(0x01, v, r, s, badVs[i]);
                (IFirewallSponsor.Reason rBadV,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdBadV));
                assertEq(rBadV, IFirewallSponsor.Reason.BadSignature, "non-27/28 v must be rejected");
            }
        }

        // 5f-g. Unknown issuer, add issuer -> pass, remove issuer -> reject
        {
            (bytes memory pdUnknown,) = _signVoucher(sponsor, ALT_ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);
            (IFirewallSponsor.Reason rUnknown,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdUnknown));
            assertEq(rUnknown, IFirewallSponsor.Reason.BadSignature, "unknown issuer must be rejected");

            vm.prank(owner);
            vm.expectRevert(IFirewallSponsor.ZeroAddress.selector);
            sponsor.setIssuer(address(0), true);

            vm.prank(owner);
            sponsor.setIssuer(altIssuer, true);
            (IFirewallSponsor.Reason rAdded,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdUnknown));
            assertEq(rAdded, IFirewallSponsor.Reason.Approved, "added issuer must be approved");

            vm.prank(owner);
            sponsor.setIssuer(altIssuer, false);
            (IFirewallSponsor.Reason rRemoved,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdUnknown));
            assertEq(rRemoved, IFirewallSponsor.Reason.BadSignature, "removed issuer must be rejected");
        }
    }

    // ---------------------------------------------------------------------
    // 6. Malformed Version Byte & Length
    // ---------------------------------------------------------------------

    function test_Voucher_MalformedVersionAndLength() public view {
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        bytes32 digest = sponsor.voucherDigest(senderA, REFERENCE_APP, RUN_SELECTOR, v);
        (uint8 vSig, bytes32 r, bytes32 s) = vm.sign(ISSUER_PK, digest);

        // Wrong version bytes: 0x00, 0x02, 0xff
        uint8[3] memory badVersions = [uint8(0x00), uint8(0x02), uint8(0xff)];
        for (uint256 i = 0; i < badVersions.length; i++) {
            bytes memory pdVer = _packVoucher(badVersions[i], v, r, s, vSig);
            (IFirewallSponsor.Reason rVer,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdVer));
            assertEq(rVer, IFirewallSponsor.Reason.VoucherMalformed, "wrong version byte must fail VoucherMalformed");
        }

        // Wrong byte lengths: 1, 157, 159
        bytes memory len1 = hex"01";
        bytes memory len157 = new bytes(157);
        len157[0] = 0x01;
        bytes memory len159 = new bytes(159);
        len159[0] = 0x01;

        (IFirewallSponsor.Reason r1,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, len1));
        (IFirewallSponsor.Reason r157,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, len157));
        (IFirewallSponsor.Reason r159,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, len159));
        assertEq(r1, IFirewallSponsor.Reason.VoucherMalformed, "len 1 must fail VoucherMalformed");
        assertEq(r157, IFirewallSponsor.Reason.VoucherMalformed, "len 157 must fail VoucherMalformed");
        assertEq(r159, IFirewallSponsor.Reason.VoucherMalformed, "len 159 must fail VoucherMalformed");
    }

    // ---------------------------------------------------------------------
    // 7. Cumulative Voucher Budget Exhaustion & Zero Limits
    // ---------------------------------------------------------------------

    function test_Voucher_CumulativeBudgetExhaustionAndZeroLimits() public {
        // Budget enough for 3 calls + 500 wei dust (not enough for 4th call)
        {
            uint128 voucherBudget = uint128(reserve * 3 + 500);
            IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, voucherBudget, bytes32(0));
            (bytes memory pd, bytes32 voucherId) =
                _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

            for (uint64 n = 0; n < 3; n++) {
                vm.prank(senderA);
                assertTrue(sponsor.willPay(_buildRunCtx(senderA, n, 7, pd)), "call within voucher budget must succeed");
                assertEq(
                    sponsor.voucherSpent(senderA, voucherId),
                    reserve * (uint256(n) + 1),
                    "cumulative voucherSpent mismatch"
                );
            }

            // 4th call exceeds remaining 500 wei -> VoucherBudgetExhausted
            (IFirewallSponsor.Reason rExh,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 3, 7, pd));
            assertEq(rExh, IFirewallSponsor.Reason.VoucherBudgetExhausted, "4th call must fail VoucherBudgetExhausted");

            vm.prank(senderA);
            assertFalse(sponsor.willPay(_buildRunCtx(senderA, 3, 7, pd)), "willPay must decline exhausted voucher");
            assertEq(sponsor.voucherSpent(senderA, voucherId), reserve * 3, "failed call must not mutate voucherSpent");
        }

        // Zero budgetWei -> VoucherLimits
        {
            IFirewallSponsor.VoucherData memory vZeroBud = _defaultVoucher(0, 10, 0, 0, bytes32(0));
            (bytes memory pdZeroBud,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vZeroBud);
            (IFirewallSponsor.Reason rZeroBud,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdZeroBud));
            assertEq(rZeroBud, IFirewallSponsor.Reason.VoucherLimits, "zero v.budgetWei must fail VoucherLimits");
        }

        // Zero maxGasLimit -> VoucherLimits
        {
            IFirewallSponsor.VoucherData memory vZeroGas = IFirewallSponsor.VoucherData({
                nonceFrom: 0,
                nonceUntil: 10,
                epoch: 0,
                maxGasLimit: 0,
                maxFeePerGas: DEFAULT_GLOBAL_MAX_FEE,
                budgetWei: uint128(reserve * 2),
                dataHash: bytes32(0)
            });
            (bytes memory pdZeroGas,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vZeroGas);
            (IFirewallSponsor.Reason rZeroGas,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdZeroGas));
            assertEq(rZeroGas, IFirewallSponsor.Reason.VoucherLimits, "zero v.maxGasLimit must fail VoucherLimits");
        }

        // ctx.maxFeePerGas > v.maxFeePerGas -> VoucherLimits
        {
            IFirewallSponsor.VoucherData memory vLowFee = IFirewallSponsor.VoucherData({
                nonceFrom: 0,
                nonceUntil: 10,
                epoch: 0,
                maxGasLimit: DEFAULT_MAX_GAS,
                maxFeePerGas: uint128(DEFAULT_MAX_FEE - 1),
                budgetWei: uint128(reserve * 2),
                dataHash: bytes32(0)
            });
            (bytes memory pdLowFee,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vLowFee);
            (IFirewallSponsor.Reason rLowFee,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdLowFee));
            assertEq(rLowFee, IFirewallSponsor.Reason.VoucherLimits, "maxFee > v.maxFeePerGas must fail VoucherLimits");
        }

        // Single call reserveWei > v.budgetWei (with non-zero v.budgetWei) -> VoucherBudgetExhausted
        {
            IFirewallSponsor.VoucherData memory vSmallBud = _defaultVoucher(0, 10, 0, uint128(reserve - 1), bytes32(0));
            (bytes memory pdSmallBud,) =
                _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vSmallBud);
            (IFirewallSponsor.Reason rSmallBud,,,,) = sponsor.checkPayment(_buildRunCtx(senderA, 0, 7, pdSmallBud));
            assertEq(
                rSmallBud,
                IFirewallSponsor.Reason.VoucherBudgetExhausted,
                "single call reserveWei > v.budgetWei must fail VoucherBudgetExhausted"
            );
        }
    }

    // ---------------------------------------------------------------------
    // 8. Deterministic EIP-712 Digest Vector Verification (SPEC_FREEZE §4)
    // ---------------------------------------------------------------------

    function test_Voucher_DeterministicEIP712DigestVector() public view {
        bytes32 expectedDomain = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("FirewallSponsor")),
                keccak256(bytes("1")),
                ATLANTIC_CHAIN_ID,
                address(sponsor)
            )
        );
        assertEq(sponsor.DOMAIN_SEPARATOR(), expectedDomain, "DOMAIN_SEPARATOR must match EIP-712 spec");

        IFirewallSponsor.VoucherData memory v = IFirewallSponsor.VoucherData({
            nonceFrom: 42,
            nonceUntil: 62,
            epoch: 3,
            maxGasLimit: 280_000,
            maxFeePerGas: 20 gwei,
            budgetWei: 0.5 ether,
            dataHash: keccak256(abi.encodeWithSelector(RUN_SELECTOR, uint256(7)))
        });

        bytes32 structHash = keccak256(
            abi.encode(
                VOUCHER_TYPEHASH,
                senderA,
                REFERENCE_APP,
                RUN_SELECTOR,
                v.dataHash,
                v.nonceFrom,
                v.nonceUntil,
                v.epoch,
                v.maxGasLimit,
                v.maxFeePerGas,
                v.budgetWei
            )
        );
        bytes32 expectedDigest = keccak256(abi.encodePacked("\x19\x01", expectedDomain, structHash));

        bytes32 contractDigest = sponsor.voucherDigest(senderA, REFERENCE_APP, RUN_SELECTOR, v);
        assertEq(contractDigest, expectedDigest, "voucherDigest must match canonical EIP-712 digest");
    }

    // ---------------------------------------------------------------------
    // 9. Cross-Language Bit-Exact Parity with TypeScript cli/src/voucher.ts
    // ---------------------------------------------------------------------

    function _decodeCrossLangHelper(bytes calldata raw)
        external
        pure
        returns (bool ok, IFirewallSponsor.VoucherData memory data, bytes32 r, bytes32 s, uint8 v)
    {
        return VoucherLib.decode(raw);
    }

    function test_Voucher_CrossLanguageTypeScriptVector() public view {
        // Exact 158-byte voucher generated by TypeScript `cli/test/voucher.test.ts` (Anvil key #0).
        bytes memory tsPayerData =
            hex"01000000000000000000000000000000130000000000000000000445c0000000000000000000000004a817c800000000000000000000470de4df8200000000000000000000000000000000000000000000000000000000000000000000660bd50bbb579226b96604b8e8d2fa7e8f0ccbb43935fa34fa9fcc3803fe940666b928ec7d23f7e7a112be9b91c2e8765dc05023cfa1079eb041624c95b002551b";

        (bool ok, IFirewallSponsor.VoucherData memory decoded, bytes32 r, bytes32 s, uint8 v) =
            this._decodeCrossLangHelper(tsPayerData);
        assertTrue(ok, "TS 158-byte voucher must decode cleanly in Solidity");
        assertEq(uint256(decoded.nonceFrom), 0, "nonceFrom mismatch");
        assertEq(uint256(decoded.nonceUntil), 19, "nonceUntil mismatch");
        assertEq(uint256(decoded.epoch), 0, "epoch mismatch");
        assertEq(uint256(decoded.maxGasLimit), 280_000, "maxGasLimit mismatch");
        assertEq(uint256(decoded.maxFeePerGas), 20_000_000_000, "maxFeePerGas mismatch");
        assertEq(uint256(decoded.budgetWei), 20_000_000_000_000_000, "budgetWei mismatch");
        assertEq(decoded.dataHash, bytes32(0), "dataHash mismatch");

        address tsVerifyingContract = 0x1111111111111111111111111111111111111111;
        address tsSender = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
        address tsExpectedIssuer = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

        bytes32 domainSep = VoucherLib.computeDomainSeparator(ATLANTIC_CHAIN_ID, tsVerifyingContract);
        assertEq(
            domainSep,
            0xb99403a0ea0b1f1294bf6ac3447c1b9ea79be4e8a2caa52d25bfb532d63db1ae,
            "domainSeparator Solidity <-> TypeScript mismatch"
        );

        bytes32 digest = VoucherLib.voucherDigest(domainSep, tsSender, REFERENCE_APP, RUN_SELECTOR, decoded);
        assertEq(
            digest,
            0x3ac40f848d68b06c2caba773632bf77b0c9016d35601a48256083ba884439d4c,
            "voucherDigest Solidity <-> TypeScript mismatch"
        );

        address recovered = VoucherLib.recoverSigner(digest, v, r, s);
        assertEq(recovered, tsExpectedIssuer, "ecrecover issuer Solidity <-> TypeScript mismatch");
    }
}

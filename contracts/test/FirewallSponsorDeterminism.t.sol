// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ISponsor} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {TestBase} from "./TestBase.sol";

/// @notice Pharos parallel-execution determinism, storage-slot isolation, direct-call safety,
///         and runtime bytecode opcode audit tests on real Pharos Atlantic fork.
contract FirewallSponsorDeterminismTest is TestBase {
    uint256 private reserve;

    function setUp() public {
        _ensureAtlanticFork();
        _initActors();
        sponsor = _deploySponsor(true);
        reserve = uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE;
    }

    // ---------------------------------------------------------------------
    // 1. Block-Environment Determinism Fuzz (timestamp, number, prevrandao)
    // ---------------------------------------------------------------------

    struct CheckSnap {
        IFirewallSponsor.Reason reason;
        uint8 failedIdx;
        uint256 reserveWei;
        bytes32 ruleKey;
        bytes32 voucherId;
    }

    function _snapCheck(ISponsor.PaymentContext memory ctx) internal view returns (CheckSnap memory s) {
        (s.reason, s.failedIdx, s.reserveWei, s.ruleKey, s.voucherId) = sponsor.checkPayment(ctx);
    }

    function testFuzz_DeterminismAcrossBlockEnvironment(
        uint64 newTimestamp,
        uint64 newBlockNumber,
        bytes32 newPrevrandao,
        uint8 authModeRaw,
        uint256 nRaw
    ) public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode(uint256(authModeRaw) % 3));
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 10 ether);

        bytes memory pd;
        {
            IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
            (pd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);
        }
        ISponsor.PaymentContext memory ctx = _buildRunCtx(senderA, 3, (nRaw % 3 == 0) ? 0 : (nRaw % 100) + 1, pd);

        CheckSnap memory s1 = _snapCheck(ctx);

        // Mutate block environment arbitrarily
        vm.warp(uint256(newTimestamp));
        vm.roll(uint256(newBlockNumber));
        vm.prevrandao(newPrevrandao);

        CheckSnap memory s2 = _snapCheck(ctx);

        assertEq(s1.reason, s2.reason, "checkPayment reason must be invariant to block env");
        assertEq(uint256(s1.failedIdx), uint256(s2.failedIdx), "failedArgIndex must be invariant to block env");
        assertEq(s1.reserveWei, s2.reserveWei, "reserveWei must be invariant to block env");
        assertEq(s1.ruleKey, s2.ruleKey, "ruleKey must be invariant to block env");
        assertEq(s1.voucherId, s2.voucherId, "voucherId must be invariant to block env");
    }

    // ---------------------------------------------------------------------
    // 2. Storage-Write Isolation (Parallel-Execution Conflict-Freedom)
    // ---------------------------------------------------------------------

    function _findMappingBaseSlot(address key, uint256 expectedVal) internal view returns (uint256) {
        for (uint256 s = 0; s < 64; s++) {
            bytes32 slot = keccak256(abi.encode(key, s));
            if (uint256(vm.load(address(sponsor), slot)) == expectedVal) {
                return s;
            }
        }
        revert("failed to locate budgetWei mapping base slot");
    }

    function _findNestedMappingBaseSlot(address outerKey, bytes32 innerKey, bytes32 targetSlot)
        internal
        pure
        returns (uint256)
    {
        for (uint256 s = 0; s < 64; s++) {
            bytes32 outer = keccak256(abi.encode(outerKey, s));
            bytes32 slot = keccak256(abi.encode(innerKey, outer));
            if (slot == targetSlot) {
                return s;
            }
        }
        revert("failed to locate voucherSpent nested mapping base slot");
    }

    function _assertZeroExternalTouch() internal {
        (bytes32[] memory regReads, bytes32[] memory regWrites) = vm.accesses(SPONSOR_REGISTRY);
        (bytes32[] memory appReads, bytes32[] memory appWrites) = vm.accesses(REFERENCE_APP);
        assertEq(regReads.length, 0, "willPay must not read SponsorRegistry");
        assertEq(regWrites.length, 0, "willPay must not write SponsorRegistry");
        assertEq(appReads.length, 0, "willPay must not read ReferenceApp");
        assertEq(appWrites.length, 0, "willPay must not write ReferenceApp");
    }

    function test_StorageWriteIsolation_BudgetOnly_ExactSinglePerSenderSlot() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        uint256 uniqueAmountA = 1_234_567_890_123_456_789;
        uint256 uniqueAmountB = 2_345_678_901_234_567_890;

        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), uniqueAmountA);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderB), uniqueAmountB);

        uint256 budgetSlot = _findMappingBaseSlot(senderA, uniqueAmountA);
        bytes32 expectedSlotA = keccak256(abi.encode(senderA, budgetSlot));
        bytes32 expectedSlotB = keccak256(abi.encode(senderB, budgetSlot));
        assertTrue(expectedSlotA != expectedSlotB, "sender A and B budget slots must be distinct");

        // Sender A approval writes EXACTLY 1 slot: keccak256(abi.encode(senderA, budgetSlot))
        vm.record();
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, "")), "senderA BUDGET_ONLY must approve");
        (, bytes32[] memory writesA) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();

        assertEq(writesA.length, 1, "BUDGET_ONLY must write exactly 1 storage slot");
        assertEq(writesA[0], expectedSlotA, "BUDGET_ONLY write must be senderA budget slot");
        assertEq(uint256(vm.load(address(sponsor), expectedSlotB)), uniqueAmountB, "senderB slot must be untouched");

        // Sender B approval writes EXACTLY 1 slot: keccak256(abi.encode(senderB, budgetSlot))
        vm.record();
        vm.prank(senderB);
        assertTrue(sponsor.willPay(_buildRunCtx(senderB, 0, 7, "")), "senderB BUDGET_ONLY must approve");
        (, bytes32[] memory writesB) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();

        assertEq(writesB.length, 1, "BUDGET_ONLY senderB must write exactly 1 storage slot");
        assertEq(writesB[0], expectedSlotB, "BUDGET_ONLY write must be senderB budget slot");
        assertTrue(writesA[0] != writesB[0], "sender A and B write sets must be completely disjoint");
    }

    function test_StorageWriteIsolation_VoucherOnly_ExactSinglePerSenderSlot() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.VOUCHER_ONLY);

        IFirewallSponsor.VoucherData memory vA = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        IFirewallSponsor.VoucherData memory vB = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdA, bytes32 idA) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vA);
        (bytes memory pdB, bytes32 idB) = _signVoucher(sponsor, ISSUER_PK, senderB, REFERENCE_APP, RUN_SELECTOR, vB);

        // Sender A VOUCHER_ONLY writes EXACTLY 1 slot: voucherSpent[senderA][idA]
        vm.record();
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pdA)), "senderA VOUCHER_ONLY must approve");
        (, bytes32[] memory writesA) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();

        assertEq(writesA.length, 1, "VOUCHER_ONLY must write exactly 1 storage slot");
        uint256 voucherSpentSlot = _findNestedMappingBaseSlot(senderA, idA, writesA[0]);
        assertEq(uint256(vm.load(address(sponsor), writesA[0])), reserve, "voucherSpent slot must hold reserveWei");

        // Sender B VOUCHER_ONLY writes EXACTLY 1 slot: voucherSpent[senderB][idB]
        bytes32 expectedSlotB = keccak256(abi.encode(idB, keccak256(abi.encode(senderB, voucherSpentSlot))));
        vm.record();
        vm.prank(senderB);
        assertTrue(sponsor.willPay(_buildRunCtx(senderB, 0, 7, pdB)), "senderB VOUCHER_ONLY must approve");
        (, bytes32[] memory writesB) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();

        assertEq(writesB.length, 1, "VOUCHER_ONLY senderB must write exactly 1 storage slot");
        assertEq(writesB[0], expectedSlotB, "VOUCHER_ONLY write must match voucherSpent[senderB][idB]");
        assertTrue(writesA[0] != writesB[0], "sender A and B voucher write sets must be disjoint");
    }

    function test_StorageWriteIsolation_BudgetAndVoucher_ExactTwoDisjointSlots() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_AND_VOUCHER);

        uint256 uniqueAmountA = 3_141_592_653_589_793_238;
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), uniqueAmountA);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderB), uniqueAmountA + 1);
        uint256 budgetSlot = _findMappingBaseSlot(senderA, uniqueAmountA);

        IFirewallSponsor.VoucherData memory vA = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        IFirewallSponsor.VoucherData memory vB = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pdA, bytes32 idA) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, vA);
        (bytes memory pdB, bytes32 idB) = _signVoucher(sponsor, ISSUER_PK, senderB, REFERENCE_APP, RUN_SELECTOR, vB);

        // Sender A writes EXACTLY 2 slots
        vm.record();
        vm.prank(senderA);
        assertTrue(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pdA)), "senderA BUDGET_AND_VOUCHER must approve");
        (, bytes32[] memory writesA) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();
        assertEq(writesA.length, 2, "BUDGET_AND_VOUCHER must write exactly 2 slots");

        bytes32 expectedBudgetA = keccak256(abi.encode(senderA, budgetSlot));
        bytes32 otherSlotA = (writesA[0] == expectedBudgetA) ? writesA[1] : writesA[0];
        assertTrue(
            writesA[0] == expectedBudgetA || writesA[1] == expectedBudgetA,
            "BUDGET_AND_VOUCHER must include senderA budget slot"
        );
        uint256 voucherSpentSlot = _findNestedMappingBaseSlot(senderA, idA, otherSlotA);

        // Sender B writes EXACTLY 2 slots, completely disjoint from Sender A
        vm.record();
        vm.prank(senderB);
        assertTrue(sponsor.willPay(_buildRunCtx(senderB, 0, 7, pdB)), "senderB BUDGET_AND_VOUCHER must approve");
        (, bytes32[] memory writesB) = vm.accesses(address(sponsor));
        _assertZeroExternalTouch();
        assertEq(writesB.length, 2, "BUDGET_AND_VOUCHER senderB must write exactly 2 slots");

        bytes32 expectedBudgetB = keccak256(abi.encode(senderB, budgetSlot));
        bytes32 expectedVoucherB = keccak256(abi.encode(idB, keccak256(abi.encode(senderB, voucherSpentSlot))));
        bool hasBothB = (writesB[0] == expectedBudgetB && writesB[1] == expectedVoucherB)
            || (writesB[0] == expectedVoucherB && writesB[1] == expectedBudgetB);
        assertTrue(hasBothB, "senderB writes must be exact {budgetSlotB, voucherSpentSlotB}");

        for (uint256 i = 0; i < writesA.length; i++) {
            for (uint256 j = 0; j < writesB.length; j++) {
                assertTrue(writesA[i] != writesB[j], "sender A and B write sets must have ZERO overlap");
            }
        }
    }

    function test_StorageWriteIsolation_DeclineWritesZeroSlots() public {
        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_AND_VOUCHER);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 10 ether);

        // 1. ArgRuleFailed decline writes 0 slots
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(0, 10, 0, uint128(reserve * 5), bytes32(0));
        (bytes memory pd,) = _signVoucher(sponsor, ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);

        vm.record();
        vm.prank(senderA);
        assertFalse(sponsor.willPay(_buildRunCtx(senderA, 0, 0, pd)), "run(0) must decline");
        (, bytes32[] memory w1) = vm.accesses(address(sponsor));
        assertEq(w1.length, 0, "ArgRuleFailed decline must write 0 slots");

        // 2. VoucherMissing decline writes 0 slots
        vm.record();
        vm.prank(senderA);
        assertFalse(sponsor.willPay(_buildRunCtx(senderA, 0, 7, "")), "missing voucher must decline");
        (, bytes32[] memory w2) = vm.accesses(address(sponsor));
        assertEq(w2.length, 0, "VoucherMissing decline must write 0 slots");

        // 3. BadSignature decline writes 0 slots
        (bytes memory badPd,) = _signVoucher(sponsor, ALT_ISSUER_PK, senderA, REFERENCE_APP, RUN_SELECTOR, v);
        vm.record();
        vm.prank(senderA);
        assertFalse(sponsor.willPay(_buildRunCtx(senderA, 0, 7, badPd)), "bad sig must decline");
        (, bytes32[] memory w3) = vm.accesses(address(sponsor));
        assertEq(w3.length, 0, "BadSignature decline must write 0 slots");

        // 4. NoBudget decline writes 0 slots
        vm.record();
        vm.prank(senderB);
        assertFalse(sponsor.willPay(_buildRunCtx(senderB, 0, 7, pd)), "no budget must decline");
        (, bytes32[] memory w4) = vm.accesses(address(sponsor));
        assertEq(w4.length, 0, "NoBudget decline must write 0 slots");

        // 5. Paused decline writes 0 slots
        vm.prank(operator);
        sponsor.setPaused(true);
        vm.record();
        vm.prank(senderA);
        assertFalse(sponsor.willPay(_buildRunCtx(senderA, 0, 7, pd)), "paused must decline");
        (, bytes32[] memory w5) = vm.accesses(address(sponsor));
        assertEq(w5.length, 0, "Paused decline must write 0 slots");
    }

    // ---------------------------------------------------------------------
    // 3. Direct-Call Safety (ctx.sender != msg.sender)
    // ---------------------------------------------------------------------

    function testFuzz_DirectCallSafety_MismatchedSenderAlwaysFalseAndZeroWrites(address caller) public {
        vm.assume(caller != senderA);

        _configureReferenceAppRunRule(sponsor, IFirewallSponsor.AuthMode.BUDGET_ONLY);
        vm.prank(owner);
        sponsor.grantBudget(_addrArray(senderA), 5 ether);

        ISponsor.PaymentContext memory ctx = _buildRunCtx(senderA, 0, 7, "");
        (IFirewallSponsor.Reason preview,,,,) = sponsor.checkPayment(ctx);
        assertEq(preview, IFirewallSponsor.Reason.Approved, "checkPayment must approve valid ctx");

        vm.record();
        vm.prank(caller);
        bool paid = sponsor.willPay(ctx);
        (, bytes32[] memory writes) = vm.accesses(address(sponsor));

        assertFalse(paid, "direct call with ctx.sender != msg.sender must return false");
        assertEq(writes.length, 0, "direct call with ctx.sender != msg.sender must write 0 slots");
        assertEq(sponsor.budgetWei(senderA), 5 ether, "senderA budget must remain untouched");
    }

    // ---------------------------------------------------------------------
    // 4. Runtime Bytecode Opcode Audit (skipping PUSH data & CBOR metadata)
    // ---------------------------------------------------------------------

    function test_RuntimeBytecode_ZeroForbiddenOpcodes() public view {
        bytes memory code = address(sponsor).code;
        assertGt(code.length, 100, "deployed runtime code unexpectedly short");

        // Strip trailing Solidity CBOR metadata (length-prefixed at final 2 bytes)
        uint256 codeEnd = code.length;
        if (codeEnd >= 2) {
            uint256 metaLen = (uint256(uint8(code[codeEnd - 2])) << 8) | uint256(uint8(code[codeEnd - 1]));
            if (metaLen > 0 && metaLen + 2 <= codeEnd) {
                uint8 cborMarker = uint8(code[codeEnd - 2 - metaLen]);
                if (cborMarker == 0xa2 || cborMarker == 0xa1) {
                    codeEnd = codeEnd - 2 - metaLen;
                }
            }
        }

        uint256 instructions = 0;
        uint256 i = 0;
        while (i < codeEnd) {
            uint8 op = uint8(code[i]);
            instructions++;

            // Forbidden nondeterministic / dangerous opcodes:
            assertTrue(op != 0x40, "forbidden opcode BLOCKHASH (0x40) found in runtime bytecode");
            assertTrue(op != 0x41, "forbidden opcode COINBASE (0x41) found in runtime bytecode");
            assertTrue(op != 0x42, "forbidden opcode TIMESTAMP (0x42) found in runtime bytecode");
            assertTrue(op != 0x43, "forbidden opcode NUMBER (0x43) found in runtime bytecode");
            assertTrue(op != 0x44, "forbidden opcode PREVRANDAO (0x44) found in runtime bytecode");
            assertTrue(op != 0xf2, "forbidden opcode CALLCODE (0xf2) found in runtime bytecode");
            assertTrue(op != 0xf4, "forbidden opcode DELEGATECALL (0xf4) found in runtime bytecode");
            assertTrue(op != 0xff, "forbidden opcode SELFDESTRUCT (0xff) found in runtime bytecode");

            // Skip PUSH1 (0x60) .. PUSH32 (0x7f) immediate operand bytes accurately
            if (op >= 0x60 && op <= 0x7f) {
                i += 1 + (uint256(op) - 0x5f);
            } else {
                i += 1;
            }
        }

        assertGt(instructions, 100, "opcode scanner must inspect full contract bytecode");
    }
}

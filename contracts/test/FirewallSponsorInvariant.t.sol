// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ISponsor} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {FirewallSponsor} from "../src/FirewallSponsor.sol";
import {TestBase} from "./TestBase.sol";

/// @notice Stateful invariant handler driving multi-sender traffic (A, B, C) against FirewallSponsor
///         on a real Pharos Atlantic fork (zero mocks).
contract FirewallSponsorHandler is TestBase {
    struct TrackedVoucher {
        address sender;
        bytes32 voucherId;
        uint128 budgetCap;
        bytes payerData;
        uint64 nonceFrom;
        uint64 nonceUntil;
        uint32 epoch;
    }

    address public immutable handlerOwner;
    uint256 public immutable handlerIssuerPk;
    address[3] public senders; // [0]=senderA, [1]=senderB, [2]=senderC

    IFirewallSponsor.AuthMode public currentMode;

    mapping(address => uint256) public ghostGrantedWei;
    mapping(address => uint256) public ghostSpentWei;
    mapping(address => uint64) public nextNonce;
    mapping(address => uint256) public activeVoucherIdx;

    TrackedVoucher[] public trackedVouchers;

    uint256 public topUpCounter;
    uint256 public ghostTotalApprovals;
    uint256 public ghostTotalDeclines;
    uint256 public ghostZeroArgApprovals;
    bool public ghostArgRuleViolated;
    bool public ghostBudgetRoseInWillPay;
    bool public ghostCrossSenderMutation;
    bool public ghostEpochRevocationBypassed;

    constructor(
        FirewallSponsor sponsor_,
        address owner_,
        uint256 issuerPk_,
        address senderA_,
        address senderB_,
        address senderC_
    ) {
        sponsor = sponsor_;
        handlerOwner = owner_;
        handlerIssuerPk = issuerPk_;
        senders[0] = senderA_;
        senders[1] = senderB_;
        senders[2] = senderC_;

        // Initial budgets for all 3 senders
        uint256 initialBudget = 0.05 ether;
        address[] memory all = new address[](3);
        all[0] = senderA_;
        all[1] = senderB_;
        all[2] = senderC_;
        vm.prank(handlerOwner);
        sponsor.grantBudget(all, initialBudget);
        for (uint256 i = 0; i < 3; i++) {
            ghostGrantedWei[senders[i]] = initialBudget;
        }

        // Start in BUDGET_ONLY with strict ReferenceApp.run(n >= 1) rule
        _setMode(IFirewallSponsor.AuthMode.BUDGET_ONLY);

        // Issue initial nonce-window vouchers for all 3 senders
        for (uint256 i = 0; i < 3; i++) {
            _issueFreshVoucher(senders[i], 0, 100, 0.02 ether);
        }
    }

    function _setMode(IFirewallSponsor.AuthMode mode) internal {
        IFirewallSponsor.Rule memory rule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: mode,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 36,
            maxDataLen: 36
        });
        IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
        checks[0] = IFirewallSponsor.ArgCheck({word: 0, op: IFirewallSponsor.Op.GTE, a: 1, b: 0});
        vm.prank(handlerOwner);
        sponsor.setRule(REFERENCE_APP, RUN_SELECTOR, rule, checks);
        currentMode = mode;
    }

    function _ensureMode(IFirewallSponsor.AuthMode mode) internal {
        if (currentMode != mode) {
            _setMode(mode);
        }
    }

    function _issueFreshVoucher(address s, uint64 nonceFrom, uint64 nonceUntil, uint128 budgetCap) internal {
        uint32 ep = sponsor.senderEpoch(s);
        IFirewallSponsor.VoucherData memory v = _defaultVoucher(nonceFrom, nonceUntil, ep, budgetCap, bytes32(0));
        (bytes memory pd, bytes32 vid) = _signVoucher(sponsor, handlerIssuerPk, s, REFERENCE_APP, RUN_SELECTOR, v);

        trackedVouchers.push(
            TrackedVoucher({
                sender: s,
                voucherId: vid,
                budgetCap: budgetCap,
                payerData: pd,
                nonceFrom: nonceFrom,
                nonceUntil: nonceUntil,
                epoch: ep
            })
        );
        activeVoucherIdx[s] = trackedVouchers.length - 1;
    }

    function _snapshotBudgets() internal view returns (uint256[3] memory b) {
        b[0] = sponsor.budgetWei(senders[0]);
        b[1] = sponsor.budgetWei(senders[1]);
        b[2] = sponsor.budgetWei(senders[2]);
    }

    function _recordIsolationAndOutcome(
        uint256 actorIdx,
        uint256 n,
        uint256 reserveWei,
        bool deductsOnChainBudget,
        uint256[3] memory beforeBudgets,
        bool paid
    ) internal {
        uint256[3] memory afterBudgets = _snapshotBudgets();

        for (uint256 i = 0; i < 3; i++) {
            if (afterBudgets[i] > beforeBudgets[i]) {
                ghostBudgetRoseInWillPay = true;
            }
            if (i != actorIdx && afterBudgets[i] != beforeBudgets[i]) {
                ghostCrossSenderMutation = true;
            }
        }

        if (paid) {
            ghostTotalApprovals++;
            if (n == 0) {
                ghostArgRuleViolated = true;
                ghostZeroArgApprovals++;
            }
            if (deductsOnChainBudget) {
                ghostSpentWei[senders[actorIdx]] += reserveWei;
            }
        } else {
            ghostTotalDeclines++;
            if (afterBudgets[actorIdx] != beforeBudgets[actorIdx]) {
                ghostCrossSenderMutation = true;
            }
        }
    }

    // ---------------------------------------------------------------------
    // Fuzzable Stateful Actions
    // ---------------------------------------------------------------------

    /// @notice Drives BUDGET_ONLY traffic exclusively on senderA or senderC (never touching senderB's budget).
    function actBudgetOnlyCall(bool useSenderC, uint256 nRaw, uint64 gasRaw, uint128 feeRaw) external {
        _ensureMode(IFirewallSponsor.AuthMode.BUDGET_ONLY);

        uint256 actorIdx = useSenderC ? 2 : 0; // A (0) or C (2) only
        address actor = senders[actorIdx];

        uint256 n = (nRaw % 5 == 0) ? 0 : (nRaw % 1000) + 1;
        uint64 gasLimit = uint64(_bound(gasRaw, 50_000, DEFAULT_MAX_GAS));
        uint256 maxFee = _bound(feeRaw, 1 gwei, DEFAULT_GLOBAL_MAX_FEE);
        uint64 nonce = nextNonce[actor]++;

        ISponsor.PaymentContext memory ctx = _buildCtx(
            actor, nonce, gasLimit, maxFee, REFERENCE_APP, 0, abi.encodeWithSelector(RUN_SELECTOR, n), ""
        );

        uint256[3] memory beforeBudgets = _snapshotBudgets();
        vm.prank(actor);
        bool paid = sponsor.willPay(ctx);

        _recordIsolationAndOutcome(actorIdx, n, uint256(gasLimit) * maxFee, true, beforeBudgets, paid);
    }

    /// @notice Drives VOUCHER_ONLY traffic across all 3 senders (A, B, C) without touching on-chain budgets.
    function actVoucherOnlyCall(uint8 senderChoice, uint256 nRaw, uint64 gasRaw, uint128 feeRaw) external {
        _ensureMode(IFirewallSponsor.AuthMode.VOUCHER_ONLY);

        uint256 actorIdx = uint256(senderChoice) % 3;
        address actor = senders[actorIdx];
        TrackedVoucher storage tv = trackedVouchers[activeVoucherIdx[actor]];

        uint256 n = (nRaw % 5 == 0) ? 0 : (nRaw % 1000) + 1;
        uint64 gasLimit = uint64(_bound(gasRaw, 50_000, DEFAULT_MAX_GAS));
        uint256 maxFee = _bound(feeRaw, 1 gwei, DEFAULT_GLOBAL_MAX_FEE);
        uint64 nonce = nextNonce[actor]++;

        ISponsor.PaymentContext memory ctx = _buildCtx(
            actor, nonce, gasLimit, maxFee, REFERENCE_APP, 0, abi.encodeWithSelector(RUN_SELECTOR, n), tv.payerData
        );

        uint256[3] memory beforeBudgets = _snapshotBudgets();
        vm.prank(actor);
        bool paid = sponsor.willPay(ctx);

        _recordIsolationAndOutcome(actorIdx, n, uint256(gasLimit) * maxFee, false, beforeBudgets, paid);
    }

    /// @notice Drives BUDGET_AND_VOUCHER traffic on senderA or senderC (keeping senderB's budget isolated).
    function actBudgetAndVoucherCall(bool useSenderC, uint256 nRaw, uint64 gasRaw, uint128 feeRaw) external {
        _ensureMode(IFirewallSponsor.AuthMode.BUDGET_AND_VOUCHER);

        uint256 actorIdx = useSenderC ? 2 : 0; // A (0) or C (2) only
        address actor = senders[actorIdx];
        TrackedVoucher storage tv = trackedVouchers[activeVoucherIdx[actor]];

        uint256 n = (nRaw % 5 == 0) ? 0 : (nRaw % 1000) + 1;
        uint64 gasLimit = uint64(_bound(gasRaw, 50_000, DEFAULT_MAX_GAS));
        uint256 maxFee = _bound(feeRaw, 1 gwei, DEFAULT_GLOBAL_MAX_FEE);
        uint64 nonce = nextNonce[actor]++;

        ISponsor.PaymentContext memory ctx = _buildCtx(
            actor, nonce, gasLimit, maxFee, REFERENCE_APP, 0, abi.encodeWithSelector(RUN_SELECTOR, n), tv.payerData
        );

        uint256[3] memory beforeBudgets = _snapshotBudgets();
        vm.prank(actor);
        bool paid = sponsor.willPay(ctx);

        _recordIsolationAndOutcome(actorIdx, n, uint256(gasLimit) * maxFee, true, beforeBudgets, paid);
    }

    /// @notice Explicitly attempts forbidden run(0) across all senders and auth modes.
    function actDeclinedZeroArgCall(uint8 senderChoice, uint8 modeChoice) external {
        IFirewallSponsor.AuthMode mode = IFirewallSponsor.AuthMode(uint256(modeChoice) % 3);
        _ensureMode(mode);

        uint256 actorIdx = uint256(senderChoice) % 3;
        address actor = senders[actorIdx];
        TrackedVoucher storage tv = trackedVouchers[activeVoucherIdx[actor]];

        ISponsor.PaymentContext memory ctx = _buildRunCtx(actor, nextNonce[actor], 0, tv.payerData);
        uint256[3] memory beforeBudgets = _snapshotBudgets();

        vm.prank(actor);
        bool paid = sponsor.willPay(ctx);

        _recordIsolationAndOutcome(
            actorIdx,
            0,
            uint256(DEFAULT_GAS_LIMIT) * DEFAULT_MAX_FEE,
            mode != IFirewallSponsor.AuthMode.VOUCHER_ONLY,
            beforeBudgets,
            paid
        );
    }

    /// @notice Bumps a sender's epoch, verifies their old voucher is revoked, and issues a fresh voucher.
    function actBumpEpochAndReissue(uint8 senderChoice, uint128 capRaw) external {
        _ensureMode(IFirewallSponsor.AuthMode.VOUCHER_ONLY);

        uint256 actorIdx = uint256(senderChoice) % 3;
        address actor = senders[actorIdx];
        bytes memory oldPayerData = trackedVouchers[activeVoucherIdx[actor]].payerData;

        vm.prank(handlerOwner);
        sponsor.bumpSenderEpoch(actor);

        // Old voucher must immediately fail under the new epoch
        vm.prank(actor);
        bool oldStillWorked = sponsor.willPay(_buildRunCtx(actor, nextNonce[actor], 7, oldPayerData));
        if (oldStillWorked) {
            ghostEpochRevocationBypassed = true;
        }

        // Issue a new voucher covering the next 100 nonces
        uint64 startNonce = nextNonce[actor];
        uint128 newCap = uint128(_bound(capRaw, 0.005 ether, 0.05 ether));
        _issueFreshVoucher(actor, startNonce, startNonce + 100, newCap);
    }

    /// @notice Tops up senderA or senderC budget using unique batchId to keep fuzz runs rich.
    function actTopUpSender(bool useSenderC, uint256 addRaw) external {
        uint256 actorIdx = useSenderC ? 2 : 0;
        address actor = senders[actorIdx];
        uint256 addWei = _bound(addRaw, 0.005 ether, 0.05 ether);
        bytes32 batchId = keccak256(abi.encodePacked("inv-topup", ++topUpCounter));

        uint256 beforeB = sponsor.budgetWei(senders[1]);
        vm.prank(handlerOwner);
        sponsor.topUpBudget(batchId, _addrArray(actor), addWei);
        ghostGrantedWei[actor] += addWei;

        if (sponsor.budgetWei(senders[1]) != beforeB) {
            ghostCrossSenderMutation = true;
        }
    }

    // ---------------------------------------------------------------------
    // View helpers for invariants
    // ---------------------------------------------------------------------

    function trackedVoucherCount() external view returns (uint256) {
        return trackedVouchers.length;
    }

    function getTrackedVoucherMeta(uint256 idx)
        external
        view
        returns (address sender, bytes32 voucherId, uint128 budgetCap)
    {
        TrackedVoucher storage tv = trackedVouchers[idx];
        return (tv.sender, tv.voucherId, tv.budgetCap);
    }
}

/// @notice Foundry stateful invariant suite for FirewallSponsor on real Pharos Atlantic fork.
/// forge-config: default.invariant.runs = 64
/// forge-config: default.invariant.depth = 32
contract FirewallSponsorInvariantTest is TestBase {
    struct FuzzSelector {
        address addr;
        bytes4[] selectors;
    }

    FirewallSponsorHandler internal handler;
    address[] private _targetContracts;
    address[] private _targetSenders;
    FuzzSelector[] private _targetSelectors;

    function setUp() public {
        _ensureAtlanticFork();
        _initActors();
        sponsor = _deploySponsor(true);
        handler = new FirewallSponsorHandler(sponsor, owner, ISSUER_PK, senderA, senderB, senderC);

        _targetContracts.push(address(handler));
        // Pin invariant fuzzer caller set to deterministic test actors so real-fork runs
        // do not generate thousands of random EOA account RPC lookups against Atlantic.
        _targetSenders.push(owner);
        _targetSenders.push(senderA);
        _targetSenders.push(senderB);
        _targetSenders.push(senderC);

        bytes4[] memory sels = new bytes4[](6);
        sels[0] = FirewallSponsorHandler.actBudgetOnlyCall.selector;
        sels[1] = FirewallSponsorHandler.actVoucherOnlyCall.selector;
        sels[2] = FirewallSponsorHandler.actBudgetAndVoucherCall.selector;
        sels[3] = FirewallSponsorHandler.actDeclinedZeroArgCall.selector;
        sels[4] = FirewallSponsorHandler.actBumpEpochAndReissue.selector;
        sels[5] = FirewallSponsorHandler.actTopUpSender.selector;

        _targetSelectors.push(FuzzSelector({addr: address(handler), selectors: sels}));
    }

    function targetContracts() external view returns (address[] memory) {
        return _targetContracts;
    }

    function targetSenders() external view returns (address[] memory) {
        return _targetSenders;
    }

    function targetSelectors() external view returns (FuzzSelector[] memory) {
        return _targetSelectors;
    }

    /// @notice Invariant 1: Total spent + remaining budgetWei == total granted for every sender;
    ///         budget never rises inside willPay and never exceeds granted.
    function invariant_BudgetConservationAllSenders() public view {
        assertFalse(handler.ghostBudgetRoseInWillPay(), "budgetWei must never rise during willPay");

        address[3] memory accounts = [senderA, senderB, senderC];
        for (uint256 i = 0; i < 3; i++) {
            address acc = accounts[i];
            uint256 remaining = sponsor.budgetWei(acc);
            uint256 spent = handler.ghostSpentWei(acc);
            uint256 granted = handler.ghostGrantedWei(acc);

            assertLe(remaining, granted, "remaining budgetWei must never exceed total granted");
            assertEq(spent + remaining, granted, "spent + remaining must equal total granted");
        }
    }

    /// @notice Invariant 2: Cumulative voucherSpent[sender][voucherId] <= voucher.budgetWei always.
    function invariant_VoucherSpendNeverExceedsBudgetCap() public view {
        assertFalse(handler.ghostEpochRevocationBypassed(), "revoked epoch voucher must never approve");

        uint256 count = handler.trackedVoucherCount();
        for (uint256 i = 0; i < count; i++) {
            (address s, bytes32 vid, uint128 cap) = handler.getTrackedVoucherMeta(i);
            uint256 spent = sponsor.voucherSpent(s, vid);
            assertLe(spent, uint256(cap), "voucherSpent must never exceed voucher.budgetWei");
        }
    }

    /// @notice Invariant 3: Account B's on-chain budget never decreases when only A or C transact,
    ///         and no sender's action ever mutates another sender's budget slot.
    function invariant_SenderBBudgetIsolatedFromAC() public view {
        assertFalse(handler.ghostCrossSenderMutation(), "cross-sender budget mutation detected");
        assertEq(
            sponsor.budgetWei(senderB),
            handler.ghostGrantedWei(senderB),
            "senderB on-chain budget must never decrease when only A or C spend budget"
        );
    }

    /// @notice Invariant 4: Total willPay approvals never violate the ReferenceApp run(n >= 1) firewall rule.
    function invariant_ApprovalsNeverViolateRunArgRule() public view {
        assertFalse(handler.ghostArgRuleViolated(), "willPay approved a tx violating run(n >= 1)");
        assertEq(handler.ghostZeroArgApprovals(), 0, "run(0) must have zero approvals");
    }
}

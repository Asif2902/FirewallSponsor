// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISponsor, ISponsorRegistry} from "./ISponsor.sol";
import {IFirewallSponsor} from "./IFirewallSponsor.sol";
import {ArgRules} from "./lib/ArgRules.sol";
import {VoucherLib} from "./lib/VoucherLib.sol";

/// @title FirewallSponsor
/// @notice Pharos Atlantic Track 1 custom `ISponsor` policy contract combining a deterministic calldata
///         revert firewall with EIP-712 nonce-window session vouchers.
/// @dev Parallel-execution invariant: `willPay` writes ONLY per-sender storage slots (`budgetWei[msg.sender]`
///      and/or `voucherSpent[msg.sender][voucherId]`) — zero shared global counters or hot slots.
///      Determinism invariant: `willPay` never reverts on policy rejection, never reads block timestamp/number/
///      blockhash/prevrandao/coinbase, and makes zero external contract calls (only the `ecrecover` precompile).
contract FirewallSponsor is IFirewallSponsor {
    // -------------------------------------------------------------------------
    // Constants & Immutables
    // -------------------------------------------------------------------------

    uint256 public constant MAX_ARG_CHECKS = 8;

    ISponsorRegistry public immutable registry;
    uint256 private immutable INITIAL_CHAIN_ID;
    bytes32 private immutable INITIAL_DOMAIN_SEPARATOR;

    // -------------------------------------------------------------------------
    // Storage (hot `willPay` globals packed into a single slot)
    // -------------------------------------------------------------------------

    bool public override paused;
    uint128 public override globalMaxFeePerGas;

    address public override owner;
    address public override operator;

    mapping(address => uint256) public override budgetWei;
    mapping(address => bool) public override granted;
    mapping(bytes32 => bool) public topUpApplied;
    mapping(address => mapping(bytes32 => uint256)) public override voucherSpent;
    mapping(address => uint32) public override senderEpoch;
    mapping(address => bool) public override issuers;

    mapping(bytes32 => Rule) private _rules;
    mapping(bytes32 => ArgCheck[]) private _argChecks;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyOperator() {
        if (msg.sender != operator && msg.sender != owner) revert NotOperator();
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor & Receive
    // -------------------------------------------------------------------------

    constructor(address registry_, address operator_, address initialIssuer_, uint128 globalMaxFeePerGas_) {
        if (registry_ == address(0) || operator_ == address(0)) revert ZeroAddress();
        if (globalMaxFeePerGas_ == 0) revert InvalidConfig();

        registry = ISponsorRegistry(registry_);
        owner = msg.sender;
        operator = operator_;
        paused = true;
        globalMaxFeePerGas = globalMaxFeePerGas_;

        INITIAL_CHAIN_ID = block.chainid;
        INITIAL_DOMAIN_SEPARATOR = VoucherLib.computeDomainSeparator(block.chainid, address(this));

        emit OwnershipTransferred(address(0), msg.sender);
        emit OperatorSet(operator_);
        emit GlobalMaxFeePerGasSet(globalMaxFeePerGas_);
        emit PausedSet(true);

        if (initialIssuer_ != address(0)) {
            issuers[initialIssuer_] = true;
            emit IssuerSet(initialIssuer_, true);
        }
    }

    receive() external payable {}

    // -------------------------------------------------------------------------
    // ERC-165 & ISponsor
    // -------------------------------------------------------------------------

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x1e0cf379;
    }

    /// @inheritdoc ISponsor
    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        if (ctx.sender != msg.sender) return false;

        (Reason reason,, uint256 reserveWei, bytes32 ruleKey, bytes32 voucherId, AuthMode authMode) = _evaluate(ctx);
        if (reason != Reason.Approved) return false;

        if (authMode != AuthMode.VOUCHER_ONLY) {
            unchecked {
                budgetWei[msg.sender] -= reserveWei;
            }
        }
        if (authMode != AuthMode.BUDGET_ONLY) {
            unchecked {
                voucherSpent[msg.sender][voucherId] += reserveWei;
            }
        }

        // _evaluate only invokes the pure ecrecover precompile (0x01), so no reentrancy is possible
        // forge-lint: disable-next-line(reentrancy-events)
        emit Sponsored(msg.sender, ctx.nonce, ruleKey, reserveWei, voucherId);
        return true;
    }

    // -------------------------------------------------------------------------
    // Policy Evaluation & Views
    // -------------------------------------------------------------------------

    /// @inheritdoc IFirewallSponsor
    function checkPayment(PaymentContext calldata ctx)
        external
        view
        override
        returns (Reason reason, uint8 failedArgIndex, uint256 reserveWei, bytes32 ruleKey, bytes32 voucherId)
    {
        (reason, failedArgIndex, reserveWei, ruleKey, voucherId,) = _evaluate(ctx);
    }

    /// @inheritdoc IFirewallSponsor
    function computeRuleKey(address target, bytes4 selector) public pure override returns (bytes32) {
        return keccak256(abi.encodePacked(target, selector));
    }

    /// @inheritdoc IFirewallSponsor
    function getRule(address target, bytes4 selector)
        external
        view
        override
        returns (Rule memory rule, ArgCheck[] memory checks)
    {
        bytes32 ruleKey = computeRuleKey(target, selector);
        rule = _rules[ruleKey];
        checks = _argChecks[ruleKey];
    }

    /// @inheritdoc IFirewallSponsor
    function remainingBudgetWei(address account) external view override returns (uint256) {
        return budgetWei[account];
    }

    /// @inheritdoc IFirewallSponsor
    function voucherDigest(address sender, address target, bytes4 selector, VoucherData calldata v)
        external
        view
        override
        returns (bytes32)
    {
        return VoucherLib.voucherDigest(DOMAIN_SEPARATOR(), sender, target, selector, v);
    }

    /// @inheritdoc IFirewallSponsor
    function DOMAIN_SEPARATOR() public view override returns (bytes32) {
        if (block.chainid == INITIAL_CHAIN_ID) {
            return INITIAL_DOMAIN_SEPARATOR;
        }
        return VoucherLib.computeDomainSeparator(block.chainid, address(this));
    }

    // -------------------------------------------------------------------------
    // Internal Policy Evaluation (SPEC_FREEZE.md Section 5 exact order)
    // -------------------------------------------------------------------------

    function _evaluate(PaymentContext calldata ctx)
        internal
        view
        returns (
            Reason reason,
            uint8 failedArgIndex,
            uint256 reserveWei,
            bytes32 ruleKey,
            bytes32 voucherId,
            AuthMode authMode
        )
    {
        // 1. Paused check
        if (paused) return (Reason.Paused, 0, 0, bytes32(0), bytes32(0), AuthMode.BUDGET_ONLY);

        // 2. Chain ID check
        if (ctx.chainId != block.chainid) {
            return (Reason.WrongChain, 0, 0, bytes32(0), bytes32(0), AuthMode.BUDGET_ONLY);
        }

        // 3. Single-call check
        if (ctx.calls.length != 1) {
            return (Reason.NotSingleCall, 0, 0, bytes32(0), bytes32(0), AuthMode.BUDGET_ONLY);
        }

        Call calldata c = ctx.calls[0];

        // 4. Zero native value check
        if (c.value != 0) {
            return (Reason.NonZeroValue, 0, 0, bytes32(0), bytes32(0), AuthMode.BUDGET_ONLY);
        }

        // 5. Minimum 4-byte selector check
        if (c.data.length < 4) {
            return (Reason.ShortCalldata, 0, 0, bytes32(0), bytes32(0), AuthMode.BUDGET_ONLY);
        }

        // 6. Rule lookup
        bytes4 selector = bytes4(c.data[0:4]);
        ruleKey = computeRuleKey(c.to, selector);
        Rule storage rule = _rules[ruleKey];
        if (!rule.enabled) {
            return (Reason.NoRule, 0, 0, ruleKey, bytes32(0), AuthMode.BUDGET_ONLY);
        }

        // 7. Gas limit cap check
        if (ctx.gasLimit == 0 || ctx.gasLimit > rule.maxGas) {
            return (Reason.GasCapExceeded, 0, 0, ruleKey, bytes32(0), AuthMode.BUDGET_ONLY);
        }

        // 8. Fee cap check (rule override or global fallback)
        {
            uint128 effectiveFeeCap = rule.maxFeePerGas;
            if (effectiveFeeCap == 0) effectiveFeeCap = globalMaxFeePerGas;
            if (ctx.maxFeePerGas > effectiveFeeCap) {
                return (Reason.FeeCapExceeded, 0, 0, ruleKey, bytes32(0), AuthMode.BUDGET_ONLY);
            }
        }

        // 9. Calldata length bounds check
        {
            uint32 maxLen = rule.maxDataLen;
            if (c.data.length < rule.minDataLen || (maxLen != 0 && c.data.length > maxLen)) {
                return (Reason.CalldataLength, 0, 0, ruleKey, bytes32(0), AuthMode.BUDGET_ONLY);
            }
        }

        // 10. Static calldata argument word rules
        {
            (bool argsOk, uint8 failIdx) = ArgRules.evaluateStorage(_argChecks[ruleKey], c.data);
            if (!argsOk) {
                return (Reason.ArgRuleFailed, failIdx, 0, ruleKey, bytes32(0), AuthMode.BUDGET_ONLY);
            }
        }

        // 11. Worst-case gas fee reservation (gasLimit <= uint64.max and maxFeePerGas <= uint128.max => < 2^192)
        unchecked {
            reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
        }

        authMode = rule.authMode;

        // 12. Per-sender on-chain budget check
        if (authMode != AuthMode.VOUCHER_ONLY) {
            uint256 bal = budgetWei[ctx.sender];
            if (bal == 0 || bal < reserveWei) {
                return (Reason.NoBudget, 0, reserveWei, ruleKey, bytes32(0), authMode);
            }
        }

        // 13. Nonce-window EIP-712 voucher check
        if (authMode != AuthMode.BUDGET_ONLY) {
            (Reason vReason, bytes32 vId) = _evaluateVoucher(ctx, selector, reserveWei);
            if (vReason != Reason.Approved) {
                return (vReason, 0, reserveWei, ruleKey, vId, authMode);
            }
            voucherId = vId;
        }

        // 14. Approved
        return (Reason.Approved, 0, reserveWei, ruleKey, voucherId, authMode);
    }

    function _evaluateVoucher(PaymentContext calldata ctx, bytes4 selector, uint256 reserveWei)
        internal
        view
        returns (Reason, bytes32)
    {
        if (ctx.payerData.length == 0) {
            return (Reason.VoucherMissing, bytes32(0));
        }

        (bool decoded, VoucherData memory v, bytes32 r, bytes32 s, uint8 sigV) = VoucherLib.decode(ctx.payerData);
        if (!decoded) {
            return (Reason.VoucherMalformed, bytes32(0));
        }

        if (v.epoch != senderEpoch[ctx.sender]) {
            return (Reason.VoucherEpochRevoked, bytes32(0));
        }

        if (v.nonceFrom > v.nonceUntil || ctx.nonce < v.nonceFrom || ctx.nonce > v.nonceUntil) {
            return (Reason.NonceOutsideWindow, bytes32(0));
        }

        if (
            v.maxGasLimit == 0 || v.budgetWei == 0 || ctx.gasLimit > v.maxGasLimit
                || ctx.maxFeePerGas > v.maxFeePerGas
        ) {
            return (Reason.VoucherLimits, bytes32(0));
        }

        if (v.dataHash != bytes32(0) && v.dataHash != keccak256(ctx.calls[0].data)) {
            return (Reason.DataHashMismatch, bytes32(0));
        }

        bytes32 digest = VoucherLib.voucherDigest(DOMAIN_SEPARATOR(), ctx.sender, ctx.calls[0].to, selector, v);
        {
            address signer = VoucherLib.recoverSigner(digest, sigV, r, s);
            if (signer == address(0) || !issuers[signer]) {
                return (Reason.BadSignature, bytes32(0));
            }
        }

        uint256 spent = voucherSpent[ctx.sender][digest];
        if (reserveWei > v.budgetWei || spent > uint256(v.budgetWei) - reserveWei) {
            return (Reason.VoucherBudgetExhausted, digest);
        }

        return (Reason.Approved, digest);
    }

    // -------------------------------------------------------------------------
    // Admin: Rules, Budgets, Issuers, Epochs, Pause
    // -------------------------------------------------------------------------

    /// @inheritdoc IFirewallSponsor
    function setRule(address target, bytes4 selector, Rule calldata rule, ArgCheck[] calldata checks)
        external
        override
        onlyOwner
    {
        if (target == address(0)) revert ZeroAddress();
        if (selector == bytes4(0)) revert InvalidRule();
        if (checks.length > MAX_ARG_CHECKS) revert TooManyArgChecks();

        if (rule.enabled) {
            if (rule.maxGas == 0) revert InvalidRule();
            if (rule.minDataLen < 4) revert InvalidRule();
            if (rule.maxDataLen != 0 && rule.maxDataLen < rule.minDataLen) revert InvalidRule();
        }

        uint256 checkLen = checks.length;
        for (uint256 i = 0; i < checkLen;) {
            // Bounded by MAX_ARG_CHECKS (8); atomic validation reverts on any invalid check
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (!ArgRules.validateCheck(checks[i])) revert InvalidRule();
            unchecked {
                ++i;
            }
        }

        bytes32 ruleKey = computeRuleKey(target, selector);
        _rules[ruleKey] = rule;
        delete _argChecks[ruleKey];

        for (uint256 i = 0; i < checkLen;) {
            _argChecks[ruleKey].push(checks[i]);
            unchecked {
                ++i;
            }
        }

        emit RuleSet(ruleKey, target, selector, rule, checkLen);
    }

    /// @inheritdoc IFirewallSponsor
    function removeRule(address target, bytes4 selector) external override onlyOwner {
        bytes32 ruleKey = computeRuleKey(target, selector);
        delete _rules[ruleKey];
        delete _argChecks[ruleKey];
        emit RuleRemoved(ruleKey, target, selector);
    }

    /// @inheritdoc IFirewallSponsor
    function grantBudget(address[] calldata accounts, uint256 amountWei) external override onlyOperator {
        if (amountWei == 0) revert InvalidConfig();

        uint256 len = accounts.length;
        for (uint256 i = 0; i < len;) {
            address account = accounts[i];
            // Admin-only batch; atomic revert on invalid zero address
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (account == address(0)) revert ZeroAddress();

            if (granted[account]) {
                emit GrantSkipped(account, budgetWei[account]);
            } else {
                granted[account] = true;
                budgetWei[account] += amountWei;
                emit BudgetGranted(account, amountWei);
            }

            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc IFirewallSponsor
    function topUpBudget(bytes32 batchId, address[] calldata accounts, uint256 addWei)
        external
        override
        onlyOperator
    {
        if (batchId == bytes32(0) || addWei == 0) revert InvalidConfig();

        if (topUpApplied[batchId]) {
            emit TopUpBatchSkipped(batchId);
            return;
        }
        topUpApplied[batchId] = true;

        uint256 len = accounts.length;
        for (uint256 i = 0; i < len;) {
            address account = accounts[i];
            // Admin-only batch; atomic revert rolls back topUpApplied[batchId] on zero address
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (account == address(0)) revert ZeroAddress();

            uint256 newBalance = budgetWei[account] + addWei;
            budgetWei[account] = newBalance;
            emit BudgetToppedUp(batchId, account, addWei, newBalance);

            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc IFirewallSponsor
    function revokeBudget(address[] calldata accounts) external override onlyOperator {
        uint256 len = accounts.length;
        for (uint256 i = 0; i < len;) {
            address account = accounts[i];
            // Admin-only batch; atomic revert on invalid zero address
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (account == address(0)) revert ZeroAddress();

            uint256 forfeited = budgetWei[account];
            if (forfeited != 0) {
                budgetWei[account] = 0;
            }
            emit BudgetRevoked(account, forfeited);

            unchecked {
                ++i;
            }
        }
    }

    /// @inheritdoc IFirewallSponsor
    function setIssuer(address issuer, bool allowed) external override onlyOwner {
        if (issuer == address(0)) revert ZeroAddress();
        issuers[issuer] = allowed;
        emit IssuerSet(issuer, allowed);
    }

    /// @inheritdoc IFirewallSponsor
    function bumpSenderEpoch(address account) external override onlyOperator {
        if (account == address(0)) revert ZeroAddress();
        uint32 newEpoch = ++senderEpoch[account];
        emit SenderEpochBumped(account, newEpoch);
    }

    /// @inheritdoc IFirewallSponsor
    function setGlobalMaxFeePerGas(uint128 newCap) external override onlyOwner {
        if (newCap == 0) revert InvalidConfig();
        globalMaxFeePerGas = newCap;
        emit GlobalMaxFeePerGasSet(newCap);
    }

    /// @inheritdoc IFirewallSponsor
    function setPaused(bool paused_) external override {
        if (paused_) {
            if (msg.sender != operator && msg.sender != owner) revert NotOperator();
        } else {
            if (msg.sender != owner) revert NotOwner();
        }
        paused = paused_;
        emit PausedSet(paused_);
    }

    /// @inheritdoc IFirewallSponsor
    function setOperator(address operator_) external override onlyOwner {
        if (operator_ == address(0)) revert ZeroAddress();
        operator = operator_;
        emit OperatorSet(operator_);
    }

    /// @inheritdoc IFirewallSponsor
    function transferOwnership(address newOwner) external override onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    // -------------------------------------------------------------------------
    // SponsorRegistry Vault Management (Owner)
    // -------------------------------------------------------------------------

    /// @inheritdoc IFirewallSponsor
    function setVaultMaxGasPrice(uint256 priceWei) external override onlyOwner {
        registry.setMaxGasPrice(priceWei);
        // onlyOwner + trusted immutable Pharos SponsorRegistry
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultMaxGasPriceSet(priceWei);
    }

    /// @inheritdoc IFirewallSponsor
    function fundAndLock() external payable override onlyOwner {
        uint256 amount = msg.value != 0 ? msg.value : address(this).balance;
        if (amount == 0) revert InvalidConfig();
        registry.lock{value: amount}();
        // onlyOwner + trusted immutable Pharos SponsorRegistry
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultFundedAndLocked(amount);
    }

    /// @inheritdoc IFirewallSponsor
    function requestVaultExit() external override onlyOwner {
        uint256 amount = registry.lockedBalanceOf(address(this));
        if (amount == 0) revert InvalidConfig();
        registry.withdraw(amount);
        // onlyOwner + trusted immutable Pharos SponsorRegistry
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultExitRequested(amount);
    }

    /// @inheritdoc IFirewallSponsor
    function claimVaultExit() external override onlyOwner {
        uint256 beforeBal = address(this).balance;
        registry.claim();
        uint256 claimed = address(this).balance - beforeBal;

        address recipient = owner;
        // onlyOwner; claimed amount is only known after trusted registry.claim()
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultExitClaimed(recipient, claimed);
        if (claimed != 0) {
            (bool ok,) = payable(recipient).call{value: claimed}("");
            if (!ok) revert TransferFailed();
        }
    }

    /// @inheritdoc IFirewallSponsor
    function sweep(address payable to) external override onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        uint256 amount = address(this).balance;
        if (amount == 0) return;

        emit NativeSwept(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @inheritdoc IFirewallSponsor
    function lockedBalance() external view override returns (uint256) {
        return registry.lockedBalanceOf(address(this));
    }

    /// @inheritdoc IFirewallSponsor
    function vaultStatus()
        external
        view
        override
        returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)
    {
        lockedWei = registry.lockedBalanceOf(address(this));
        maxGasPriceWei = registry.maxGasPriceOf(address(this));
        (pendingExitWei, exitReadyBlock) = registry.withdrawalOf(address(this));
    }
}

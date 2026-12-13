// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IERC165, ISponsor} from "./ISponsor.sol";

/// @notice Frozen interface for FirewallSponsor (Pharos Atlantic Track 1).
interface IFirewallSponsor is ISponsor, IERC165 {
    /// @notice Authorization mode per (target, selector) rule.
    enum AuthMode {
        BUDGET_ONLY,        // 0: requires per-sender on-chain budgetWei[sender]
        VOUCHER_ONLY,       // 1: requires signed nonce-window voucher; capped by voucher.budgetWei
        BUDGET_AND_VOUCHER  // 2: requires both per-sender budgetWei[sender] and valid signed voucher
    }

    /// @notice Deterministic comparison operator over a 32-byte static calldata argument word.
    enum Op {
        NONE,          // 0: invalid / rejected in setRule
        EQ,            // 1: word == a
        NEQ,           // 2: word != a
        LTE,           // 3: word <= a
        GTE,           // 4: word >= a
        RANGE,         // 5: a <= word && word <= b
        NONZERO_ADDR,  // 6: word != 0 && (word >> 160) == 0
        BITMASK_ALL,   // 7: (word & a) == a
        BITMASK_ANY    // 8: (word & a) != 0
    }

    /// @notice Canonical policy decision codes. Index 0 is the sole approval outcome.
    enum Reason {
        Approved,               // 0
        Paused,                 // 1
        WrongChain,             // 2
        NotSingleCall,          // 3
        NonZeroValue,           // 4
        ShortCalldata,          // 5
        NoRule,                 // 6
        GasCapExceeded,         // 7
        FeeCapExceeded,         // 8
        CalldataLength,         // 9
        ArgRuleFailed,          // 10
        NoBudget,               // 11
        VoucherMissing,         // 12
        VoucherMalformed,       // 13
        VoucherEpochRevoked,    // 14
        NonceOutsideWindow,     // 15
        VoucherLimits,          // 16
        DataHashMismatch,       // 17
        BadSignature,           // 18
        VoucherBudgetExhausted, // 19
        SenderMismatch          // 20
    }

    /// @notice Single calldata word check. Word `word` lives at calldata bytes [4 + 32*word, 4 + 32*word + 32).
    struct ArgCheck {
        uint16 word;
        Op op;
        uint256 a;
        uint256 b;
    }

    /// @notice Per-(target, selector) policy rule.
    struct Rule {
        bool enabled;
        AuthMode authMode;
        uint64 maxGas;        // per-tx gasLimit ceiling (> 0 when enabled)
        uint128 maxFeePerGas; // per-tx maxFeePerGas ceiling (0 = use globalMaxFeePerGas)
        uint32 minDataLen;    // minimum calldata length including 4-byte selector (>= 4 when enabled)
        uint32 maxDataLen;    // maximum calldata length including selector (0 = unbounded)
    }

    /// @notice Unsigned EIP-712 voucher fields (used by voucherDigest helper).
    struct VoucherData {
        uint64 nonceFrom;
        uint64 nonceUntil;
        uint32 epoch;
        uint64 maxGasLimit;
        uint128 maxFeePerGas;
        uint128 budgetWei;
        bytes32 dataHash;
    }

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    /// @notice Emitted inside willPay on approval (retained even if the target call reverts).
    event Sponsored(
        address indexed sender,
        uint64 indexed nonce,
        bytes32 indexed ruleKey,
        uint256 reserveWei,
        bytes32 voucherId
    );

    event RuleSet(bytes32 indexed ruleKey, address indexed target, bytes4 indexed selector, Rule rule, uint256 checkCount);
    event RuleRemoved(bytes32 indexed ruleKey, address indexed target, bytes4 indexed selector);
    event BudgetGranted(address indexed account, uint256 amountWei);
    event GrantSkipped(address indexed account, uint256 remainingWei);
    event BudgetToppedUp(bytes32 indexed batchId, address indexed account, uint256 addedWei, uint256 remainingWei);
    event TopUpBatchSkipped(bytes32 indexed batchId);
    event BudgetRevoked(address indexed account, uint256 forfeitedWei);
    event IssuerSet(address indexed issuer, bool allowed);
    event SenderEpochBumped(address indexed account, uint32 newEpoch);
    event GlobalMaxFeePerGasSet(uint128 maxFeePerGas);
    event PausedSet(bool paused);
    event OperatorSet(address indexed operator);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event VaultMaxGasPriceSet(uint256 priceWei);
    event VaultFundedAndLocked(uint256 amountWei);
    event VaultExitRequested(uint256 amountWei);
    event VaultExitClaimed(address indexed recipient, uint256 amountWei);
    event NativeSwept(address indexed recipient, uint256 amountWei);

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    error NotOwner();
    error NotOperator();
    error ZeroAddress();
    error InvalidConfig();
    error InvalidRule();
    error TooManyArgChecks();
    error TransferFailed();

    // ---------------------------------------------------------------------
    // Policy evaluation & views
    // ---------------------------------------------------------------------

    function checkPayment(PaymentContext calldata ctx)
        external
        view
        returns (Reason reason, uint8 failedArgIndex, uint256 reserveWei, bytes32 ruleKey, bytes32 voucherId);

    function computeRuleKey(address target, bytes4 selector) external pure returns (bytes32);
    function getRule(address target, bytes4 selector) external view returns (Rule memory rule, ArgCheck[] memory checks);
    function remainingBudgetWei(address account) external view returns (uint256);
    function budgetWei(address account) external view returns (uint256);
    function granted(address account) external view returns (bool);
    function voucherSpent(address sender, bytes32 voucherId) external view returns (uint256);
    function senderEpoch(address account) external view returns (uint32);
    function issuers(address issuer) external view returns (bool);
    function globalMaxFeePerGas() external view returns (uint128);
    function paused() external view returns (bool);
    function owner() external view returns (address);
    function operator() external view returns (address);

    function voucherDigest(address sender, address target, bytes4 selector, VoucherData calldata v)
        external
        view
        returns (bytes32);

    function DOMAIN_SEPARATOR() external view returns (bytes32);

    // ---------------------------------------------------------------------
    // Admin: rules, budgets, issuers, epochs, pause
    // ---------------------------------------------------------------------

    function setRule(address target, bytes4 selector, Rule calldata rule, ArgCheck[] calldata checks) external;
    function removeRule(address target, bytes4 selector) external;
    function grantBudget(address[] calldata accounts, uint256 amountWei) external;
    function topUpBudget(bytes32 batchId, address[] calldata accounts, uint256 addWei) external;
    function revokeBudget(address[] calldata accounts) external;
    function setIssuer(address issuer, bool allowed) external;
    function bumpSenderEpoch(address account) external;
    function setGlobalMaxFeePerGas(uint128 newCap) external;
    function setPaused(bool paused_) external;
    function setOperator(address operator_) external;
    function transferOwnership(address newOwner) external;

    // ---------------------------------------------------------------------
    // SponsorRegistry vault management (owner)
    // ---------------------------------------------------------------------

    function setVaultMaxGasPrice(uint256 priceWei) external;
    function fundAndLock() external payable;
    function requestVaultExit() external;
    function claimVaultExit() external;
    function sweep(address payable to) external;
    function lockedBalance() external view returns (uint256);

    function vaultStatus()
        external
        view
        returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock);
}

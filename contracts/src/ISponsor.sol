// SPDX-License-Identifier: Apache-2.0
// Derived from PharosNetwork / pharos-sponsored-tx-challenge-starter-kit (Apache-2.0).
pragma solidity ^0.8.20;

/// @notice Standard ERC-165 interface detection (0x01ffc9a7).
interface IERC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

/// @notice Pharos Atlantic 8-field native sponsorship interface (selector: 0x1e0cf379).
/// @dev Matches Pharos Atlantic testnet v0.19.0. The node builds the context from the signed 0x53 transaction.
interface ISponsor {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct PaymentContext {
        uint256 chainId;
        address sender;
        uint64 nonce;
        uint64 gasLimit;
        uint256 maxFeePerGas;
        uint256 effectivePriorityFeePerGas;
        Call[] calls;
        bytes payerData;
    }

    /// @notice Invoked during 0x53 execution before the target call.
    /// @dev Writes persist only when this returns canonical `true`. A `false` return, revert, or
    ///      out-of-gas rolls the whole frame back. Approved writes persist even if the target reverts.
    function willPay(PaymentContext calldata ctx) external returns (bool);
}

/// @notice Pharos Atlantic SponsorRegistry interface (0x6971878d08a820dcd2ac83a879752788ade4f6c5).
interface ISponsorRegistry {
    function lock() external payable;
    function lockFor(address sponsor) external payable;
    function lockedBalanceOf(address sponsor) external view returns (uint256);
    function setMaxGasPrice(uint256 maxGasPrice) external;
    function maxGasPriceOf(address sponsor) external view returns (uint256);
    /// @dev `amount` must equal the full locked balance. Sponsorship stops while the exit is pending.
    function withdraw(uint256 amount) external;
    /// @dev Callable once `getWithdrawDelayBlocks()` blocks have passed since `withdraw`.
    function claim() external;
    function withdrawalOf(address sponsor) external view returns (uint256 amount, uint256 readyBlock);
    function getWithdrawDelayBlocks() external view returns (uint256);
}

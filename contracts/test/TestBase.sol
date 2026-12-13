// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IERC165, ISponsor, ISponsorRegistry} from "../src/ISponsor.sol";
import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {FirewallSponsor} from "../src/FirewallSponsor.sol";

/// @notice Minimal interface for the real deployed ReferenceApp on Pharos Atlantic Testnet.
interface IReferenceApp {
    function run(uint256 n) external returns (uint256);
    function ping() external view returns (bool);
}

/// @notice Minimal Foundry cheatcode interface (no external forge-std dependency).
interface Vm {
    function prank(address msgSender) external;
    function startPrank(address msgSender) external;
    function stopPrank() external;
    function deal(address account, uint256 newBalance) external;
    function warp(uint256 newTimestamp) external;
    function roll(uint256 newHeight) external;
    function prevrandao(bytes32 newPrevrandao) external;
    function chainId(uint256 newChainId) external;
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
    function addr(uint256 privateKey) external pure returns (address keyAddr);
    function record() external;
    function accesses(address target) external returns (bytes32[] memory reads, bytes32[] memory writes);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter)
        external;
    function load(address target, bytes32 slot) external view returns (bytes32 data);
    function createSelectFork(string calldata urlOrAlias) external returns (uint256 forkId);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256 forkId);
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory value);
    function assume(bool condition) external pure;
    function getDeployedCode(string calldata artifactPath) external view returns (bytes memory deployedBytecode);
}

/// @notice Shared real-fork test harness for FirewallSponsor on Pharos Atlantic Testnet (Chain ID 688689).
/// @dev Zero mocks: always executes against real Atlantic SponsorRegistry and ReferenceApp via fork.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // ---------------------------------------------------------------------
    // Real Pharos Atlantic Testnet constants (Chain ID 688689, v0.19.0)
    // ---------------------------------------------------------------------
    uint256 internal constant ATLANTIC_CHAIN_ID = 688689;
    address internal constant SPONSOR_REGISTRY = 0x6971878D08a820dCd2ac83a879752788aDE4F6C5;
    address internal constant REFERENCE_APP = 0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983;
    address internal constant CHALLENGE_SPONSOR = 0xfa219F1493D5ee63cEbC266327E40F0A299D431B;

    bytes4 internal constant RUN_SELECTOR = bytes4(0xa444f5e9); // run(uint256)
    bytes4 internal constant PING_SELECTOR = bytes4(0x5c36b186); // ping()
    bytes4 internal constant ERC165_INTERFACE_ID = 0x01ffc9a7;
    bytes4 internal constant ISPONSOR_INTERFACE_ID = 0x1e0cf379;

    // secp256k1 curve constants
    uint256 internal constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // Default test policy parameters
    uint128 internal constant DEFAULT_GLOBAL_MAX_FEE = 20 gwei;
    uint64 internal constant DEFAULT_MAX_GAS = 280_000;
    uint64 internal constant DEFAULT_GAS_LIMIT = 220_000;
    uint256 internal constant DEFAULT_MAX_FEE = 10 gwei;

    // Deterministic test private keys
    uint256 internal constant OWNER_PK = 0xA11CE01;
    uint256 internal constant OPERATOR_PK = 0xA11CE02;
    uint256 internal constant ISSUER_PK = 0xA11CE03;
    uint256 internal constant ALT_ISSUER_PK = 0xA11CE04;
    uint256 internal constant SENDER_A_PK = 0xB0B0001;
    uint256 internal constant SENDER_B_PK = 0xB0B0002;
    uint256 internal constant SENDER_C_PK = 0xB0B0003;

    address internal owner;
    address internal operator;
    address internal issuer;
    address internal altIssuer;
    address internal senderA;
    address internal senderB;
    address internal senderC;

    FirewallSponsor internal sponsor;

    receive() external payable {}

    // ---------------------------------------------------------------------
    // Fork & deployment helpers
    // ---------------------------------------------------------------------

    function _ensureAtlanticFork() internal {
        if (block.chainid != ATLANTIC_CHAIN_ID) {
            vm.createSelectFork(vm.envOr("PHAROS_RPC_URL", string("https://atlantic.dplabs-internal.com")));
        }
        assertEq(block.chainid, ATLANTIC_CHAIN_ID, "must execute on Pharos Atlantic fork (688689)");
        assertTrue(SPONSOR_REGISTRY.code.length > 0, "real SponsorRegistry missing on fork");
        assertTrue(REFERENCE_APP.code.length > 0, "real ReferenceApp missing on fork");
    }

    function _initActors() internal {
        owner = vm.addr(OWNER_PK);
        operator = vm.addr(OPERATOR_PK);
        issuer = vm.addr(ISSUER_PK);
        altIssuer = vm.addr(ALT_ISSUER_PK);
        senderA = vm.addr(SENDER_A_PK);
        senderB = vm.addr(SENDER_B_PK);
        senderC = vm.addr(SENDER_C_PK);
    }

    function _deploySponsor(bool unpause) internal returns (FirewallSponsor deployed) {
        vm.prank(owner);
        deployed = new FirewallSponsor(SPONSOR_REGISTRY, operator, issuer, DEFAULT_GLOBAL_MAX_FEE);
        if (unpause) {
            vm.prank(owner);
            deployed.setPaused(false);
        }
    }

    function _configureReferenceAppRunRule(FirewallSponsor targetSponsor, IFirewallSponsor.AuthMode mode) internal {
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

        vm.prank(owner);
        targetSponsor.setRule(REFERENCE_APP, RUN_SELECTOR, rule, checks);
    }

    function _configureReferenceAppPingRule(FirewallSponsor targetSponsor, IFirewallSponsor.AuthMode mode) internal {
        IFirewallSponsor.Rule memory rule = IFirewallSponsor.Rule({
            enabled: true,
            authMode: mode,
            maxGas: DEFAULT_MAX_GAS,
            maxFeePerGas: 0,
            minDataLen: 4,
            maxDataLen: 4
        });
        IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](0);

        vm.prank(owner);
        targetSponsor.setRule(REFERENCE_APP, PING_SELECTOR, rule, checks);
    }

    function _addrArray(address a) internal pure returns (address[] memory arr) {
        arr = new address[](1);
        arr[0] = a;
    }

    function _addrArray2(address a, address b) internal pure returns (address[] memory arr) {
        arr = new address[](2);
        arr[0] = a;
        arr[1] = b;
    }

    // ---------------------------------------------------------------------
    // PaymentContext builders
    // ---------------------------------------------------------------------

    function _buildCtx(
        address sender,
        uint64 nonce,
        uint64 gasLimit,
        uint256 maxFeePerGas,
        address target,
        uint256 value,
        bytes memory data,
        bytes memory payerData
    ) internal pure returns (ISponsor.PaymentContext memory ctx) {
        ISponsor.Call[] memory calls = new ISponsor.Call[](1);
        calls[0] = ISponsor.Call({to: target, value: value, data: data});

        ctx = ISponsor.PaymentContext({
            chainId: ATLANTIC_CHAIN_ID,
            sender: sender,
            nonce: nonce,
            gasLimit: gasLimit,
            maxFeePerGas: maxFeePerGas,
            effectivePriorityFeePerGas: 0,
            calls: calls,
            payerData: payerData
        });
    }

    function _buildRunCtx(address sender, uint64 nonce, uint256 n, bytes memory payerData)
        internal
        pure
        returns (ISponsor.PaymentContext memory)
    {
        return _buildCtx(
            sender,
            nonce,
            DEFAULT_GAS_LIMIT,
            DEFAULT_MAX_FEE,
            REFERENCE_APP,
            0,
            abi.encodeWithSelector(RUN_SELECTOR, n),
            payerData
        );
    }

    function _buildPingCtx(address sender, uint64 nonce, bytes memory payerData)
        internal
        pure
        returns (ISponsor.PaymentContext memory)
    {
        return _buildCtx(
            sender,
            nonce,
            DEFAULT_GAS_LIMIT,
            DEFAULT_MAX_FEE,
            REFERENCE_APP,
            0,
            abi.encodeWithSelector(PING_SELECTOR),
            payerData
        );
    }

    // ---------------------------------------------------------------------
    // Voucher helpers (SPEC_FREEZE.md Section 3: 158-byte big-endian layout)
    // ---------------------------------------------------------------------

    function _defaultVoucher(
        uint64 nonceFrom,
        uint64 nonceUntil,
        uint32 epoch,
        uint128 budgetWei,
        bytes32 dataHash
    ) internal pure returns (IFirewallSponsor.VoucherData memory) {
        return IFirewallSponsor.VoucherData({
            nonceFrom: nonceFrom,
            nonceUntil: nonceUntil,
            epoch: epoch,
            maxGasLimit: DEFAULT_MAX_GAS,
            maxFeePerGas: DEFAULT_GLOBAL_MAX_FEE,
            budgetWei: budgetWei,
            dataHash: dataHash
        });
    }

    function _packVoucher(
        uint8 version,
        IFirewallSponsor.VoucherData memory v,
        bytes32 r,
        bytes32 s,
        uint8 vSig
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            version,
            v.nonceFrom,
            v.nonceUntil,
            v.epoch,
            v.maxGasLimit,
            v.maxFeePerGas,
            v.budgetWei,
            v.dataHash,
            r,
            s,
            vSig
        );
    }

    function _signVoucher(
        FirewallSponsor targetSponsor,
        uint256 signerPk,
        address sender,
        address target,
        bytes4 selector,
        IFirewallSponsor.VoucherData memory v
    ) internal view returns (bytes memory payerData, bytes32 digest) {
        digest = targetSponsor.voucherDigest(sender, target, selector, v);
        (uint8 vSig, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        assertTrue(uint256(s) <= HALF_CURVE_ORDER, "vm.sign produced high-s");
        payerData = _packVoucher(0x01, v, r, s, vSig);
        assertEq(payerData.length, 158, "packed voucher must be 158 bytes");
    }

    // ---------------------------------------------------------------------
    // Math & assertion helpers
    // ---------------------------------------------------------------------

    function _bound(uint256 x, uint256 min, uint256 max) internal pure returns (uint256) {
        require(min <= max, "bound: min > max");
        if (min == max) return min;
        if (x >= min && x <= max) return x;
        uint256 span = max - min;
        if (span == type(uint256).max) return x;
        unchecked {
            return min + (x % (span + 1));
        }
    }

    function assertTrue(bool cond, string memory err) internal pure {
        if (!cond) revert(err);
    }

    function assertFalse(bool cond, string memory err) internal pure {
        if (cond) revert(err);
    }

    function assertEq(uint256 a, uint256 b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(address a, address b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(bytes32 a, bytes32 b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(bytes4 a, bytes4 b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(bool a, bool b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(IFirewallSponsor.Reason a, IFirewallSponsor.Reason b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertEq(IFirewallSponsor.AuthMode a, IFirewallSponsor.AuthMode b, string memory err) internal pure {
        if (a != b) revert(err);
    }

    function assertGt(uint256 a, uint256 b, string memory err) internal pure {
        if (a <= b) revert(err);
    }

    function assertGe(uint256 a, uint256 b, string memory err) internal pure {
        if (a < b) revert(err);
    }

    function assertLe(uint256 a, uint256 b, string memory err) internal pure {
        if (a > b) revert(err);
    }
}

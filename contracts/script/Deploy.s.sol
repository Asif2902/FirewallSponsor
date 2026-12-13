// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IFirewallSponsor} from "../src/IFirewallSponsor.sol";
import {FirewallSponsor} from "../src/FirewallSponsor.sol";

/// @notice Minimal Foundry cheatcode interface (avoids any external forge-std dependency).
interface Vm {
    function envAddress(string calldata name) external view returns (address);
    function envUint(string calldata name) external view returns (uint256);
    function addr(uint256 privateKey) external pure returns (address);
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @title DeployFirewallSponsor
/// @notice Pure Foundry deployment script for FirewallSponsor on Pharos Atlantic Testnet (Chain ID 688689).
/// @dev Required env vars:
///      - PHAROS_SPONSOR_REGISTRY  (SponsorRegistry address)
///      - PRIVATE_KEY_DEPLOYER     (deployer private key, never hardcoded)
///      Optional env vars:
///      - OPERATOR_ADDRESS         (falls back to PRIVATE_KEY_OPERATOR addr, then deployer)
///      - ISSUER_ADDRESS           (falls back to PRIVATE_KEY_ISSUER addr, else address(0))
///      - GLOBAL_MAX_FEE_GWEI      (default: 20)
///      - PHAROS_REFERENCE_APP     (if non-zero, configures ReferenceApp.run(uint256) rule)
///      - VAULT_MAX_GAS_PRICE_GWEI (if > 0, calls setVaultMaxGasPrice on SponsorRegistry)
///      Keeps FirewallSponsor paused until vault funding is confirmed.
contract DeployFirewallSponsor {
    Vm private constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    bytes4 private constant REFERENCE_APP_RUN_SELECTOR = 0xa444f5e9; // run(uint256)
    uint64 private constant REFERENCE_APP_MAX_GAS = 280_000;
    uint32 private constant REFERENCE_APP_CALLDATA_LEN = 36;
    uint256 private constant DEFAULT_GLOBAL_MAX_FEE_GWEI = 20;

    function run() external returns (FirewallSponsor sponsor) {
        address registry = vm.envAddress("PHAROS_SPONSOR_REGISTRY");
        uint256 deployerKey = vm.envUint("PRIVATE_KEY_DEPLOYER");
        address deployer = vm.addr(deployerKey);

        address operator = _envAddressOr("OPERATOR_ADDRESS", address(0));
        if (operator == address(0)) {
            uint256 operatorKey = _envUintOr("PRIVATE_KEY_OPERATOR", 0);
            operator = operatorKey != 0 ? vm.addr(operatorKey) : deployer;
        }

        address issuer = _envAddressOr("ISSUER_ADDRESS", address(0));
        if (issuer == address(0)) {
            uint256 issuerKey = _envUintOr("PRIVATE_KEY_ISSUER", 0);
            if (issuerKey != 0) {
                issuer = vm.addr(issuerKey);
            }
        }

        uint256 globalMaxFeeGwei = _envUintOr("GLOBAL_MAX_FEE_GWEI", DEFAULT_GLOBAL_MAX_FEE_GWEI);
        require(globalMaxFeeGwei > 0 && globalMaxFeeGwei <= type(uint128).max / 1 gwei, "INVALID_GLOBAL_MAX_FEE_GWEI");
        uint128 globalMaxFeePerGas = uint128(globalMaxFeeGwei * 1 gwei);

        address referenceApp = _envAddressOr("PHAROS_REFERENCE_APP", address(0));
        uint256 vaultMaxGasPriceGwei = _envUintOr("VAULT_MAX_GAS_PRICE_GWEI", 0);

        vm.startBroadcast(deployerKey);

        sponsor = new FirewallSponsor(registry, operator, issuer, globalMaxFeePerGas);

        if (referenceApp != address(0)) {
            IFirewallSponsor.Rule memory runRule = IFirewallSponsor.Rule({
                enabled: true,
                authMode: IFirewallSponsor.AuthMode.BUDGET_AND_VOUCHER,
                maxGas: REFERENCE_APP_MAX_GAS,
                maxFeePerGas: 0,
                minDataLen: REFERENCE_APP_CALLDATA_LEN,
                maxDataLen: REFERENCE_APP_CALLDATA_LEN
            });

            IFirewallSponsor.ArgCheck[] memory checks = new IFirewallSponsor.ArgCheck[](1);
            checks[0] = IFirewallSponsor.ArgCheck({
                word: 0,
                op: IFirewallSponsor.Op.GTE,
                a: 1,
                b: 0
            });

            sponsor.setRule(referenceApp, REFERENCE_APP_RUN_SELECTOR, runRule, checks);
        }

        if (vaultMaxGasPriceGwei > 0) {
            sponsor.setVaultMaxGasPrice(vaultMaxGasPriceGwei * 1 gwei);
        }

        // Intentionally remain paused (sponsor.paused() == true) until vault funding is confirmed.
        vm.stopBroadcast();
    }

    function _envAddressOr(string memory key, address fallbackVal) internal view returns (address) {
        try vm.envAddress(key) returns (address val) {
            return val;
        } catch {
            return fallbackVal;
        }
    }

    function _envUintOr(string memory key, uint256 fallbackVal) internal view returns (uint256) {
        try vm.envUint(key) returns (uint256 val) {
            return val;
        } catch {
            return fallbackVal;
        }
    }
}

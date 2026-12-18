// SPDX-License-Identifier: MIT or Apache-2.0
pragma solidity 0.8.35;

import "forge-std/Test.sol";
import { LibString } from "solady/utils/LibString.sol";
import { Deployments } from "../../deployments/Deployments.sol";
import { GenerateGenesisPrecompileConfig } from "../../script/GenerateGenesisPrecompileConfig.s.sol";
import { SafeGenesisSpec } from "../../script/mainnet/utils/SafeGenesisSpec.sol";

/// @dev Exposes the generator's own constants and Safe configuration, so the address book and the
///      verifier's spec are compared with what genesis was actually built from
contract GeneratorConstants is GenerateGenesisPrecompileConfig {
    function owners() external view returns (address[] memory) {
        return safeOwners;
    }

    function threshold() external view returns (uint256) {
        return safeThreshold;
    }

    function validatorSafe(uint256 i) external pure returns (address) {
        return _validatorSafe(i);
    }

    function reserveSafe(uint256 i) external pure returns (address) {
        return _reserveSafe(i);
    }

    function counts() external pure returns (uint256 validators, uint256 reserves) {
        return (VALIDATOR_SAFE_COUNT, RESERVE_SAFE_COUNT);
    }

    function safeV141() external pure returns (address[10] memory a) {
        a = [
            SAFE_CREATE_CALL,
            SAFE_MULTI_SEND,
            SAFE_MULTI_SEND_CALL_ONLY,
            SAFE_L2_SINGLETON,
            SAFE_MIGRATION,
            SAFE_SINGLETON_FACTORY,
            SAFE_TO_L2_MIGRATION,
            SAFE_TO_L2_SETUP,
            SAFE_SIGN_MESSAGE_LIB,
            SAFE_SIMULATE_TX_ACCESSOR
        ];
    }

    function safeV150() external pure returns (address[13] memory a) {
        a = [
            SAFE_V150_FALLBACK_HANDLER,
            SAFE_V150_CREATE_CALL,
            SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER,
            SAFE_V150_MULTI_SEND,
            SAFE_V150_MULTI_SEND_CALL_ONLY,
            SAFE_V150_SINGLETON,
            SAFE_V150_L2_SINGLETON,
            SAFE_V150_MIGRATION,
            SAFE_V150_PROXY_FACTORY,
            SAFE_V150_TO_L2_SETUP,
            SAFE_V150_SIGN_MESSAGE_LIB,
            SAFE_V150_SIMULATE_TX_ACCESSOR,
            SAFE_V150_TOKEN_CALLBACK_HANDLER
        ];
    }

    function safeModules() external pure returns (address[7] memory a) {
        a = [
            DAIMO_P256_VERIFIER,
            FCL_P256_VERIFIER,
            SAFE_4337_MODULE,
            SAFE_MODULE_SETUP,
            SAFE_WEBAUTHN_SHARED_SIGNER,
            SAFE_WEBAUTHN_SIGNER_FACTORY,
            SAFE_WEBAUTHN_SIGNER_SINGLETON
        ];
    }
}

/// @title Genesis address book
/// @notice The Safe keys of `deployments-mainnet.json` name exactly the accounts genesis carries,
///         and the verifier's Safe spec matches the generator's Safe configuration
contract GenesisAddressBookTest is Test {
    using LibString for string;

    Deployments deployments;
    GeneratorConstants generator;
    /// @dev Every account key in precompile-config.yaml
    mapping(address => bool) genesisAccount;
    uint256 genesisAccounts;

    function setUp() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/deployments/deployments-mainnet.json"));
        deployments = abi.decode(vm.parseJson(json), (Deployments));
        generator = new GeneratorConstants();
        generator.setUp();
        _readGenesisAccounts();
    }

    function test_specMatchesGeneratorSafeConfig() public view {
        assertEq(SafeGenesisSpec.owners(), generator.owners(), "owners");
        assertEq(SafeGenesisSpec.THRESHOLD, generator.threshold(), "threshold");
        assertEq(SafeGenesisSpec.OWNER_COUNT, generator.owners().length, "owner count");
    }

    function test_tnSafesMatchGenerator() public view {
        (uint256 validatorCount, uint256 reserveCount) = generator.counts();
        assertEq(deployments.tnSafes.validators.length, validatorCount, "validator count");
        assertEq(deployments.tnSafes.reserves.length, reserveCount, "reserve count");
        for (uint256 i; i < validatorCount; ++i) {
            assertEq(deployments.tnSafes.validators[i], generator.validatorSafe(i), "validator Safe");
            _assertInYaml(deployments.tnSafes.validators[i]);
        }
        for (uint256 i; i < reserveCount; ++i) {
            assertEq(deployments.tnSafes.reserves[i], generator.reserveSafe(i), "reserve Safe");
            _assertInYaml(deployments.tnSafes.reserves[i]);
        }
    }

    function test_validatorSafesMatchValidatorSafesYaml() public view {
        string memory list = vm.readFile(string.concat(vm.projectRoot(), "/deployments/genesis/validator-safes.yaml"));
        for (uint256 i; i < deployments.tnSafes.validators.length; ++i) {
            string memory entry = string.concat('- "', vm.toString(deployments.tnSafes.validators[i]), '"');
            assertTrue(_has(list, entry), "validator Safe missing from validator-safes.yaml");
        }
    }

    function test_safeV141MatchesGenerator() public view {
        address[10] memory expected = generator.safeV141();
        address[10] memory book = [
            deployments.safeV141.CreateCall,
            deployments.safeV141.MultiSend,
            deployments.safeV141.MultiSendCallOnly,
            deployments.safeV141.SafeL2,
            deployments.safeV141.SafeMigration,
            deployments.safeV141.SafeSingletonFactory,
            deployments.safeV141.SafeToL2Migration,
            deployments.safeV141.SafeToL2Setup,
            deployments.safeV141.SignMessageLib,
            deployments.safeV141.SimulateTxAccessor
        ];
        for (uint256 i; i < book.length; ++i) {
            assertEq(book[i], expected[i], "safeV141");
            _assertInYaml(book[i]);
        }
    }

    function test_safeV150MatchesGenerator() public view {
        address[13] memory expected = generator.safeV150();
        address[13] memory book = [
            deployments.safeV150.CompatibilityFallbackHandler,
            deployments.safeV150.CreateCall,
            deployments.safeV150.ExtensibleFallbackHandler,
            deployments.safeV150.MultiSend,
            deployments.safeV150.MultiSendCallOnly,
            deployments.safeV150.Safe,
            deployments.safeV150.SafeL2,
            deployments.safeV150.SafeMigration,
            deployments.safeV150.SafeProxyFactory,
            deployments.safeV150.SafeToL2Setup,
            deployments.safeV150.SignMessageLib,
            deployments.safeV150.SimulateTxAccessor,
            deployments.safeV150.TokenCallbackHandler
        ];
        for (uint256 i; i < book.length; ++i) {
            assertEq(book[i], expected[i], "safeV150");
            _assertInYaml(book[i]);
        }
    }

    function test_safeModulesMatchGenerator() public view {
        address[7] memory expected = generator.safeModules();
        address[7] memory book = [
            deployments.safeModules.DaimoP256Verifier,
            deployments.safeModules.FCLP256Verifier,
            deployments.safeModules.Safe4337Module,
            deployments.safeModules.SafeModuleSetup,
            deployments.safeModules.SafeWebAuthnSharedSigner,
            deployments.safeModules.SafeWebAuthnSignerFactory,
            deployments.safeModules.SafeWebAuthnSignerSingleton
        ];
        for (uint256 i; i < book.length; ++i) {
            assertEq(book[i], expected[i], "safeModules");
            _assertInYaml(book[i]);
        }
    }

    function test_multicall3InYaml() public view {
        assertEq(deployments.Multicall3, 0xcA11bde05977b3631167028862bE2a173976CA11);
        _assertInYaml(deployments.Multicall3);
    }

    function test_readsEveryGenesisAccount() public view {
        assertEq(genesisAccounts, 94);
    }

    function _assertInYaml(address account) internal view {
        assertTrue(genesisAccount[account], string.concat("not a genesis account: ", vm.toString(account)));
    }

    /// @dev Streams the yaml one line at a time and records each account key. Holding the whole
    ///      800 KB file in memory and searching it once per address runs out of memory
    function _readGenesisAccounts() internal {
        string memory path = string.concat(vm.projectRoot(), "/deployments/genesis/precompile-config.yaml");
        vm.closeFile(path);
        while (true) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            if (line.startsWith('"0x')) {
                genesisAccount[vm.parseAddress(line.slice(1, 43))] = true;
                ++genesisAccounts;
            }
        }
        vm.closeFile(path);
    }

    /// @dev forge's native search; solady's in-EVM `contains` is slow on long strings
    function _has(string memory haystack, string memory needle) internal pure returns (bool) {
        return vm.indexOf(haystack, needle) != type(uint256).max;
    }
}

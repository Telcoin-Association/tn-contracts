// SPDX-License-Identifier: MIT or Apache-2.0
pragma solidity 0.8.35;

import { console2 } from "forge-std/console2.sol";
import { LibString } from "solady/utils/LibString.sol";
import { MainnetDeployBase } from "./MainnetDeployBase.sol";
import { SafeGenesisSpec } from "./utils/SafeGenesisSpec.sol";

interface IGenesisSafe {
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function nonce() external view returns (uint256);
    function domainSeparator() external view returns (bytes32);
    function getModulesPaginated(
        address start,
        uint256 pageSize
    )
        external
        view
        returns (address[] memory array, address next);
}

interface IOwnable {
    function owner() external view returns (address);
}

/// @title Mainnet Verify Genesis
/// @notice Read-only check of a live Telcoin Network mainnet against the committed genesis, run
///         before anyone signs a governance transaction. It sends no transaction and needs no key:
///
///         forge script script/mainnet/MainnetVerifyGenesis.s.sol --rpc-url mainnet -vv
///
///         A. Genesis conformance: every account in `deployments/genesis/precompile-config.yaml`
///            must carry exactly the yaml's code, nonce, balance and storage. By default this runs
///            against block 0, where nothing has moved yet, so every difference is a real
///            mismatch. If the node cannot serve block 0 state, set `GENESIS_CHECK_LATEST=true` to
///            check the latest block instead: code and storage stay exact, but a higher nonce, a
///            changed balance and EIP-7702 code on an EOA only warn,
///            because ordinary activity changes them.
///         B. Safe configuration, at the latest block: the governance Safe and the ten validator and
///            ten reserve Safes have the genesis owners and threshold, the right singleton and
///            fallback handler, no modules, no guard and no module guard, and an EIP-712 domain
///            bound to the mainnet chain id.
///         C. Address book, at the latest block: every genesis-assigned address in
///            `deployments-mainnet.json` has code, and so does every post-genesis address
///            recorded there. The ConsensusRegistry and WorkerConfigs owners are compared with the
///            governance Safe; the node's genesis ceremony sets them, so a difference only warns.
///
///         Every failure and warning is logged, and the run reverts at the end if any check failed.
contract MainnetVerifyGenesis is MainnetDeployBase {
    using LibString for string;

    string internal constant GENESIS_YAML = "/deployments/genesis/precompile-config.yaml";
    /// @dev Accounts the generator writes; see script/README.md. A parse that finds fewer has
    ///      skipped some, so the count is checked
    uint256 internal constant GENESIS_ACCOUNT_COUNT = 94;

    uint256 public failures;
    uint256 public warnings;
    /// @dev Set by `GENESIS_CHECK_LATEST`: check genesis conformance at the latest block
    bool internal checkAtLatest;

    // the account the yaml parser is on
    address internal acct;
    string internal acctLabel;
    uint256 internal acctNonce;
    uint256 internal acctBalance;
    bytes32 internal acctCodehash;
    bool internal acctHasCode;
    uint256 internal accountsSeen;

    function run() public {
        _loadMainnet();
        checkAtLatest = _genesisCheckAtLatest();

        uint256 latest = block.number;
        console2.log("chain id", block.chainid);
        console2.log("latest block", latest);

        console2.log("== A. genesis conformance ==");
        if (!checkAtLatest) _selectBlock(0);
        _checkGenesisAccounts();
        if (!checkAtLatest) _selectBlock(latest);

        console2.log("== B. Safe configuration ==");
        _checkSafes();

        console2.log("== C. address book and ownership ==");
        _checkAddressBook();
        _checkOwnership();

        console2.log("== summary ==");
        console2.log("failures", failures);
        console2.log("warnings", warnings);
        require(
            failures == 0,
            string.concat("MainnetVerifyGenesis: ", vm.toString(failures), " check(s) failed; see the FAIL lines above")
        );
    }

    /// @notice Whether genesis conformance is checked at the latest block instead of block 0
    function _genesisCheckAtLatest() internal view virtual returns (bool) {
        return vm.envOr("GENESIS_CHECK_LATEST", false);
    }

    /// @notice Moves the fork to block `number`
    /// @dev Virtual so tests can run against local state, which has no fork to roll
    function _selectBlock(uint256 number) internal virtual {
        vm.rollFork(number);
    }

    // ---------------------------------------------------------------------------------------
    // A. Genesis conformance
    // ---------------------------------------------------------------------------------------

    /// @dev Streams the generator-written yaml one line at a time, so its ~800 KB never sit in
    ///      memory at once. Each account is checked when the next one starts, and at the end
    function _checkGenesisAccounts() internal {
        string memory path = string.concat(vm.projectRoot(), GENESIS_YAML);
        vm.closeFile(path); // restart the reader if an earlier run left it mid-file
        accountsSeen = 0;
        acct = address(0);

        while (true) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break; // end of file; the yaml has no blank lines

            if (line.startsWith('"0x')) {
                _finishAccount();
                _startAccount(line);
            } else if (line.startsWith("  nonce: ")) {
                acctNonce = vm.parseUint(line.slice(9));
            } else if (line.startsWith("  balance: ")) {
                acctBalance = vm.parseUint(line.slice(11));
            } else if (line.startsWith("  code: ")) {
                acctCodehash = keccak256(vm.parseBytes(line.slice(8).replace('"', "")));
                acctHasCode = true;
            } else if (line.startsWith('    "')) {
                // `    "<slot>": "<value>"` splits on quotes into ["    ", slot, ": ", value, ""]
                string[] memory parts = vm.split(line, '"');
                _checkSlot(vm.parseBytes32(parts[1]), vm.parseBytes32(parts[3]));
            } else if (!line.eq("---") && !line.eq("  storage:")) {
                _fail(string.concat("genesis yaml: line not understood: ", line.slice(0, 60)));
            }
        }
        _finishAccount();
        vm.closeFile(path);

        if (accountsSeen != GENESIS_ACCOUNT_COUNT) {
            _fail(
                string.concat(
                    "genesis yaml: found ",
                    vm.toString(accountsSeen),
                    " accounts, expected ",
                    vm.toString(GENESIS_ACCOUNT_COUNT)
                )
            );
        } else {
            console2.log("genesis accounts checked", accountsSeen);
        }
    }

    function _startAccount(string memory line) internal {
        acct = vm.parseAddress(line.slice(1, 43));
        uint256 hash = line.indexOf("# ");
        acctLabel = hash == LibString.NOT_FOUND ? vm.toString(acct) : line.slice(hash + 2);
        acctNonce = 0;
        acctBalance = 0;
        acctCodehash = bytes32(0);
        acctHasCode = false;
        ++accountsSeen;
    }

    function _finishAccount() internal {
        if (acct == address(0)) return;

        // code is exact in both modes, except that an EOA may later take an EIP-7702 delegation
        if (acctHasCode) {
            if (acct.codehash != acctCodehash) _fail(_acctMsg("code differs from genesis"));
        } else if (acct.code.length != 0) {
            if (checkAtLatest) _warn(_acctMsg("EOA now has code (EIP-7702 delegation?)"));
            else _fail(_acctMsg("has code; genesis has none"));
        }

        uint256 liveNonce = vm.getNonce(acct);
        if (liveNonce != acctNonce) {
            string memory detail = string.concat("nonce ", vm.toString(liveNonce), ", genesis ", vm.toString(acctNonce));
            // nonces only grow: an EOA sends transactions, a factory's nonce grows with each CREATE2
            if (checkAtLatest && liveNonce > acctNonce) _warn(_acctMsg(detail));
            else _fail(_acctMsg(detail));
        }

        if (acct.balance != acctBalance) {
            string memory detail =
                string.concat("balance ", vm.toString(acct.balance), ", genesis ", vm.toString(acctBalance));
            if (checkAtLatest) _warn(_acctMsg(detail));
            else _fail(_acctMsg(detail));
        }
    }

    /// @dev Exact in both modes. A genesis Safe's nonce slot is zero and so never listed; the
    ///      slots that are listed (singleton, owners, threshold, fallback handler, the TEL supply)
    ///      change only through governance, which is what this check is for
    function _checkSlot(bytes32 slot, bytes32 expected) internal {
        bytes32 live = vm.load(acct, slot);
        if (live != expected) {
            _fail(
                _acctMsg(
                    string.concat(
                        "storage ", vm.toString(slot), " is ", vm.toString(live), ", genesis ", vm.toString(expected)
                    )
                )
            );
        }
    }

    function _acctMsg(string memory detail) internal view returns (string memory) {
        return string.concat(acctLabel, " (", vm.toString(acct), "): ", detail);
    }

    // ---------------------------------------------------------------------------------------
    // B. Safe configuration
    // ---------------------------------------------------------------------------------------

    function _checkSafes() internal {
        _checkSafe(governance, "governance Safe", deployments.safeV141.SafeL2, deployments.CompatibilityFallbackHandler);

        address[] memory validators = deployments.tnSafes.validators;
        address[] memory reserves = deployments.tnSafes.reserves;
        if (validators.length != 10) _fail("address book: tnSafes.validators must list 10 Safes");
        if (reserves.length != 10) _fail("address book: tnSafes.reserves must list 10 Safes");

        for (uint256 i; i < validators.length; ++i) {
            _checkSafe(
                validators[i],
                string.concat("validator Safe ", vm.toString(i)),
                deployments.safeV150.SafeL2,
                deployments.safeV150.CompatibilityFallbackHandler
            );
        }
        for (uint256 i; i < reserves.length; ++i) {
            _checkSafe(
                reserves[i],
                string.concat("reserve Safe ", vm.toString(i)),
                deployments.safeV150.SafeL2,
                deployments.safeV150.CompatibilityFallbackHandler
            );
        }
    }

    function _checkSafe(address safe, string memory label, address singleton, address fallbackHandler) internal {
        if (safe.code.length == 0) {
            _fail(string.concat(label, ": no code"));
            return;
        }
        IGenesisSafe s = IGenesisSafe(safe);

        if (_slotAddress(safe, SafeGenesisSpec.SINGLETON_SLOT) != singleton) {
            _fail(string.concat(label, ": singleton"));
        }
        if (_slotAddress(safe, SafeGenesisSpec.FALLBACK_HANDLER_SLOT) != fallbackHandler) {
            _fail(string.concat(label, ": fallback handler"));
        }
        if (_slotAddress(safe, SafeGenesisSpec.GUARD_SLOT) != address(0)) _fail(string.concat(label, ": has a guard"));
        if (_slotAddress(safe, SafeGenesisSpec.MODULE_GUARD_SLOT) != address(0)) {
            _fail(string.concat(label, ": has a module guard"));
        }

        if (keccak256(abi.encode(s.getOwners())) != keccak256(abi.encode(SafeGenesisSpec.owners()))) {
            _fail(string.concat(label, ": owners differ from the genesis owners"));
        }
        if (s.getThreshold() != SafeGenesisSpec.THRESHOLD) _fail(string.concat(label, ": threshold"));

        (address[] memory modules,) = s.getModulesPaginated(SafeGenesisSpec.SENTINEL, 10);
        if (modules.length != 0) _fail(string.concat(label, ": has modules enabled"));

        if (s.domainSeparator() != SafeGenesisSpec.domainSeparator(_expectedChainId(), safe)) {
            _fail(string.concat(label, ": EIP-712 domain is not bound to the mainnet chain id"));
        }

        console2.log(string.concat(label, " ok; nonce ", vm.toString(s.nonce()), ", balance (wei)"), safe.balance);
    }

    function _slotAddress(address target, bytes32 slot) internal view returns (address) {
        return address(uint160(uint256(vm.load(target, slot))));
    }

    // ---------------------------------------------------------------------------------------
    // C. Address book and ownership
    // ---------------------------------------------------------------------------------------

    function _checkAddressBook() internal {
        // genesis-assigned: must be set, and must have code
        _requireBookCode("ArachnidDeterministicDeployFactory", deployments.ArachnidDeterministicDeployFactory);
        _requireBookCode("CompatibilityFallbackHandler", deployments.CompatibilityFallbackHandler);
        _requireBookCode("ConsensusRegistry", deployments.ConsensusRegistry);
        _requireBookCode("CreateX", deployments.CreateX);
        _requireBookCode("Issuance", deployments.Issuance);
        _requireBookCode("Multicall3", deployments.Multicall3);
        _requireBookCode("Safe", deployments.Safe);
        _requireBookCode("SafeImpl", deployments.SafeImpl);
        _requireBookCode("SafeProxyFactory", deployments.SafeProxyFactory);
        _requireBookCode("StakeManager", deployments.StakeManager);
        _requireBookCode("WTEL", deployments.WTEL);
        _requireBookCode("WorkerConfigs", deployments.WorkerConfigs);
        _requireBookCode("erc4337.EntryPointV06", deployments.erc4337.EntryPointV06);
        _requireBookCode("erc4337.EntryPointV07", deployments.erc4337.EntryPointV07);
        _requireBookCode("erc4337.EntryPointV08", deployments.erc4337.EntryPointV08);
        _requireBookCode("magicAddresses.TEL_MINT_PRECOMPILE", deployments.magicAddresses.TEL_MINT_PRECOMPILE);
        _requireBookCode("uniswapV4.Permit2", deployments.uniswapV4.Permit2);

        _requireBookCode("safeModules.DaimoP256Verifier", deployments.safeModules.DaimoP256Verifier);
        _requireBookCode("safeModules.FCLP256Verifier", deployments.safeModules.FCLP256Verifier);
        _requireBookCode("safeModules.Safe4337Module", deployments.safeModules.Safe4337Module);
        _requireBookCode("safeModules.SafeModuleSetup", deployments.safeModules.SafeModuleSetup);
        _requireBookCode("safeModules.SafeWebAuthnSharedSigner", deployments.safeModules.SafeWebAuthnSharedSigner);
        _requireBookCode("safeModules.SafeWebAuthnSignerFactory", deployments.safeModules.SafeWebAuthnSignerFactory);
        _requireBookCode("safeModules.SafeWebAuthnSignerSingleton", deployments.safeModules.SafeWebAuthnSignerSingleton);

        _requireBookCode("safeV130.CompatibilityFallbackHandler", deployments.safeV130.CompatibilityFallbackHandler);
        _requireBookCode("safeV130.CreateCall", deployments.safeV130.CreateCall);
        _requireBookCode("safeV130.GnosisSafe", deployments.safeV130.GnosisSafe);
        _requireBookCode("safeV130.GnosisSafeL2", deployments.safeV130.GnosisSafeL2);
        _requireBookCode("safeV130.GnosisSafeProxyFactory", deployments.safeV130.GnosisSafeProxyFactory);
        _requireBookCode("safeV130.MultiSend", deployments.safeV130.MultiSend);
        _requireBookCode("safeV130.MultiSendCallOnly", deployments.safeV130.MultiSendCallOnly);
        _requireBookCode("safeV130.SignMessageLib", deployments.safeV130.SignMessageLib);
        _requireBookCode("safeV130.SimulateTxAccessor", deployments.safeV130.SimulateTxAccessor);

        _requireBookCode("safeV141.CreateCall", deployments.safeV141.CreateCall);
        _requireBookCode("safeV141.MultiSend", deployments.safeV141.MultiSend);
        _requireBookCode("safeV141.MultiSendCallOnly", deployments.safeV141.MultiSendCallOnly);
        _requireBookCode("safeV141.SafeL2", deployments.safeV141.SafeL2);
        _requireBookCode("safeV141.SafeMigration", deployments.safeV141.SafeMigration);
        _requireBookCode("safeV141.SafeSingletonFactory", deployments.safeV141.SafeSingletonFactory);
        _requireBookCode("safeV141.SafeToL2Migration", deployments.safeV141.SafeToL2Migration);
        _requireBookCode("safeV141.SafeToL2Setup", deployments.safeV141.SafeToL2Setup);
        _requireBookCode("safeV141.SignMessageLib", deployments.safeV141.SignMessageLib);
        _requireBookCode("safeV141.SimulateTxAccessor", deployments.safeV141.SimulateTxAccessor);

        _requireBookCode("safeV150.CompatibilityFallbackHandler", deployments.safeV150.CompatibilityFallbackHandler);
        _requireBookCode("safeV150.CreateCall", deployments.safeV150.CreateCall);
        _requireBookCode("safeV150.ExtensibleFallbackHandler", deployments.safeV150.ExtensibleFallbackHandler);
        _requireBookCode("safeV150.MultiSend", deployments.safeV150.MultiSend);
        _requireBookCode("safeV150.MultiSendCallOnly", deployments.safeV150.MultiSendCallOnly);
        _requireBookCode("safeV150.Safe", deployments.safeV150.Safe);
        _requireBookCode("safeV150.SafeL2", deployments.safeV150.SafeL2);
        _requireBookCode("safeV150.SafeMigration", deployments.safeV150.SafeMigration);
        _requireBookCode("safeV150.SafeProxyFactory", deployments.safeV150.SafeProxyFactory);
        _requireBookCode("safeV150.SafeToL2Setup", deployments.safeV150.SafeToL2Setup);
        _requireBookCode("safeV150.SignMessageLib", deployments.safeV150.SignMessageLib);
        _requireBookCode("safeV150.SimulateTxAccessor", deployments.safeV150.SimulateTxAccessor);
        _requireBookCode("safeV150.TokenCallbackHandler", deployments.safeV150.TokenCallbackHandler);

        // post-genesis: checked once a deploy script has recorded them
        _optionalBookCode("uniswapV2.UniswapV2Factory", deployments.uniswapV2.UniswapV2Factory);
        _optionalBookCode("uniswapV2.UniswapV2Router02", deployments.uniswapV2.UniswapV2Router02);
        _optionalBookCode("uniswapV3.UniswapV3Factory", deployments.uniswapV3.UniswapV3Factory);
        _optionalBookCode("uniswapV3.NFTDescriptor", deployments.uniswapV3.NFTDescriptor);
        _optionalBookCode(
            "uniswapV3.NonfungibleTokenPositionDescriptor", deployments.uniswapV3.NonfungibleTokenPositionDescriptor
        );
        _optionalBookCode("uniswapV3.NonfungiblePositionManager", deployments.uniswapV3.NonfungiblePositionManager);
        _optionalBookCode("uniswapV3.SwapRouter02", deployments.uniswapV3.SwapRouter02);
        _optionalBookCode("uniswapV3.QuoterV2", deployments.uniswapV3.QuoterV2);
        _optionalBookCode("uniswapV3.TickLens", deployments.uniswapV3.TickLens);
    }

    function _requireBookCode(string memory key, address target) internal {
        if (target == address(0)) {
            _fail(string.concat("address book: ", key, " is not set"));
        } else if (target.code.length == 0) {
            _fail(string.concat("address book: no code at ", key, " ", vm.toString(target)));
        }
    }

    function _optionalBookCode(string memory key, address target) internal {
        if (target != address(0)) _requireBookCode(key, target);
    }

    /// @dev The node's genesis ceremony passes these owners to the constructors, outside this
    ///      repo, so a difference warns rather than fails until that value is confirmed
    function _checkOwnership() internal {
        _checkOwner("ConsensusRegistry", deployments.ConsensusRegistry);
        _checkOwner("WorkerConfigs", deployments.WorkerConfigs);
    }

    function _checkOwner(string memory label, address target) internal {
        if (target.code.length == 0) return; // already failed in the address book check
        // a low-level call, so a revert or a malformed return warns instead of aborting the run
        (bool ok, bytes memory ret) = target.staticcall(abi.encodeWithSelector(IOwnable.owner.selector));
        if (!ok || ret.length != 32) {
            _warn(string.concat(label, ": owner() reverted or returned no address"));
            return;
        }
        address owner_ = abi.decode(ret, (address));
        if (owner_ == governance) {
            console2.log(string.concat(label, " owner is the governance Safe"));
        } else {
            _warn(
                string.concat(
                    label, " owner is ", vm.toString(owner_), ", not the governance Safe ", vm.toString(governance)
                )
            );
        }
    }

    // ---------------------------------------------------------------------------------------
    // Reporting
    // ---------------------------------------------------------------------------------------

    function _fail(string memory message) internal {
        ++failures;
        console2.log(string.concat("FAIL ", message));
    }

    function _warn(string memory message) internal {
        ++warnings;
        console2.log(string.concat("WARN ", message));
    }
}

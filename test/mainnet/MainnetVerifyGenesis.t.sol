// SPDX-License-Identifier: MIT or Apache-2.0
pragma solidity 0.8.35;

import "forge-std/Test.sol";
import { LibString } from "solady/utils/LibString.sol";
import { Deployments } from "../../deployments/Deployments.sol";
import { MainnetVerifyGenesis, IOwnable } from "../../script/mainnet/MainnetVerifyGenesis.s.sol";
import { SafeGenesisSpec } from "../../script/mainnet/utils/SafeGenesisSpec.sol";

/// @dev Runs the verifier against local state: accepts the test chain id, has no fork to roll,
///      and exposes each check group on its own
contract VerifyHarness is MainnetVerifyGenesis {
    bool internal atLatest;

    constructor(bool atLatest_) {
        atLatest = atLatest_;
    }

    function _expectedChainId() internal view override returns (uint256) {
        return block.chainid;
    }

    function _genesisCheckAtLatest() internal view override returns (bool) {
        return atLatest;
    }

    function _selectBlock(uint256) internal override { }

    function checkGenesisOnly() external {
        _loadMainnet();
        checkAtLatest = atLatest;
        _checkGenesisAccounts();
    }

    function checkSafesOnly() external {
        _loadMainnet();
        _checkSafes();
    }

    function checkBookOnly() external {
        _loadMainnet();
        _checkAddressBook();
        _checkOwnership();
    }
}

contract WrongChainVerifyHarness is MainnetVerifyGenesis {
    function _expectedChainId() internal view override returns (uint256) {
        return block.chainid + 1;
    }
}

interface ISafeOwnerManager {
    function addOwnerWithThreshold(address owner, uint256 threshold) external;
}

/// @title Mainnet genesis verifier
/// @notice Builds mainnet genesis locally from the committed `precompile-config.yaml`, proves the
///         verifier passes on it, then breaks one thing at a time and proves the verifier catches it
contract MainnetVerifyGenesisTest is Test {
    using LibString for string;

    Deployments deployments;
    uint256 loadedAccounts;

    function setUp() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/deployments/deployments-mainnet.json"));
        deployments = abi.decode(vm.parseJson(json), (Deployments));

        _loadGenesisYaml();

        // the node's genesis ceremony creates these outside the yaml; stand them in with code that
        // reports the governance Safe as owner
        address[3] memory nodeContracts =
            [deployments.ConsensusRegistry, deployments.Issuance, deployments.WorkerConfigs];
        for (uint256 i; i < nodeContracts.length; ++i) {
            vm.etch(nodeContracts[i], hex"00");
            vm.mockCall(nodeContracts[i], abi.encodeWithSelector(IOwnable.owner.selector), abi.encode(deployments.Safe));
        }

        // the book also records what script/mainnet/deploy/ put on chain after genesis; the address
        // book check only needs those entries to hold code, so stand in every one that is recorded
        address[9] memory postGenesis = [
            deployments.uniswapV2.UniswapV2Factory,
            deployments.uniswapV2.UniswapV2Router02,
            deployments.uniswapV3.UniswapV3Factory,
            deployments.uniswapV3.NFTDescriptor,
            deployments.uniswapV3.NonfungibleTokenPositionDescriptor,
            deployments.uniswapV3.NonfungiblePositionManager,
            deployments.uniswapV3.SwapRouter02,
            deployments.uniswapV3.QuoterV2,
            deployments.uniswapV3.TickLens
        ];
        for (uint256 i; i < postGenesis.length; ++i) {
            if (postGenesis[i] != address(0)) vm.etch(postGenesis[i], hex"00");
        }
    }

    // ---------------------------------------------------------------------------------------
    // Passing state
    // ---------------------------------------------------------------------------------------

    function test_genesisLoadsEveryAccount() public view {
        assertEq(loadedAccounts, 94);
    }

    function test_passesOnGenesis() public {
        VerifyHarness verifier = new VerifyHarness(false);
        verifier.run();
        assertEq(verifier.failures(), 0, "failures");
        assertEq(verifier.warnings(), 0, "warnings");
    }

    function test_passesOnGenesisAtLatest() public {
        VerifyHarness verifier = new VerifyHarness(true);
        verifier.run();
        assertEq(verifier.failures(), 0, "failures");
        assertEq(verifier.warnings(), 0, "warnings");
    }

    function test_specOwnersMatchGenesisSafes() public view {
        address[] memory owners = SafeGenesisSpec.owners();
        (bool ok, bytes memory ret) = deployments.Safe.staticcall(abi.encodeWithSignature("getOwners()"));
        assertTrue(ok);
        assertEq(abi.decode(ret, (address[])), owners);
    }

    // ---------------------------------------------------------------------------------------
    // Guards
    // ---------------------------------------------------------------------------------------

    function test_refusesWrongChain() public {
        WrongChainVerifyHarness verifier = new WrongChainVerifyHarness();
        vm.expectRevert();
        verifier.run();
    }

    function test_runRevertsWhenAnyCheckFails() public {
        vm.etch(deployments.CreateX, hex"00");
        VerifyHarness verifier = new VerifyHarness(false);
        vm.expectRevert(bytes("MainnetVerifyGenesis: 1 check(s) failed; see the FAIL lines above"));
        verifier.run();
    }

    // ---------------------------------------------------------------------------------------
    // A. Genesis conformance
    // ---------------------------------------------------------------------------------------

    function test_catchesWrongCode() public {
        vm.etch(deployments.safeV150.MultiSend, hex"00");
        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkGenesisOnly();
        assertEq(verifier.failures(), 1);
    }

    function test_catchesChangedBalance() public {
        address reserve = deployments.tnSafes.reserves[0];
        vm.deal(reserve, reserve.balance - 1);

        VerifyHarness strict = new VerifyHarness(false);
        strict.checkGenesisOnly();
        assertEq(strict.failures(), 1, "block 0: a changed balance fails");

        VerifyHarness atLatest = new VerifyHarness(true);
        atLatest.checkGenesisOnly();
        assertEq(atLatest.failures(), 0, "latest: a changed balance only warns");
        assertEq(atLatest.warnings(), 1);
    }

    function test_catchesChangedStorage() public {
        // the TEL precompile's total supply, slot 100
        address tel = deployments.magicAddresses.TEL_MINT_PRECOMPILE;
        vm.store(tel, bytes32(uint256(100)), bytes32(uint256(1)));

        VerifyHarness atLatest = new VerifyHarness(true);
        atLatest.checkGenesisOnly();
        assertEq(atLatest.failures(), 1, "storage is exact even at latest");
    }

    function test_nonceGrowthWarnsOnlyAtLatest() public {
        // a deployer EOA whose presigned transaction genesis marks spent at nonce 1
        address multicallDeployer = 0x05f32B3cC3888453ff71B01135B34FF8e41263F2;
        vm.setNonce(multicallDeployer, 2);

        VerifyHarness strict = new VerifyHarness(false);
        strict.checkGenesisOnly();
        assertEq(strict.failures(), 1);

        VerifyHarness atLatest = new VerifyHarness(true);
        atLatest.checkGenesisOnly();
        assertEq(atLatest.failures(), 0);
        assertEq(atLatest.warnings(), 1);
    }

    // ---------------------------------------------------------------------------------------
    // B. Safe configuration
    // ---------------------------------------------------------------------------------------

    function test_catchesAddedOwner() public {
        address safe = deployments.tnSafes.reserves[7];
        vm.prank(safe);
        ISafeOwnerManager(safe).addOwnerWithThreshold(makeAddr("intruder"), 3);

        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkSafesOnly();
        assertEq(verifier.failures(), 1);
    }

    function test_catchesGuard() public {
        address safe = deployments.Safe;
        vm.store(safe, SafeGenesisSpec.GUARD_SLOT, bytes32(uint256(uint160(makeAddr("guard")))));

        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkSafesOnly();
        assertEq(verifier.failures(), 1);
    }

    function test_catchesWrongSingleton() public {
        address safe = deployments.tnSafes.validators[0];
        vm.store(safe, SafeGenesisSpec.SINGLETON_SLOT, bytes32(uint256(uint160(deployments.safeV150.Safe))));

        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkSafesOnly();
        assertEq(verifier.failures(), 1);
    }

    // ---------------------------------------------------------------------------------------
    // C. Address book and ownership
    // ---------------------------------------------------------------------------------------

    function test_catchesMissingCode() public {
        vm.etch(deployments.WorkerConfigs, "");
        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkBookOnly();
        assertEq(verifier.failures(), 1);
    }

    function test_warnsOnNonGovernanceOwner() public {
        vm.mockCall(
            deployments.ConsensusRegistry,
            abi.encodeWithSelector(IOwnable.owner.selector),
            abi.encode(makeAddr("someone else"))
        );
        VerifyHarness verifier = new VerifyHarness(false);
        verifier.checkBookOnly();
        assertEq(verifier.failures(), 0);
        assertEq(verifier.warnings(), 1);
    }

    // ---------------------------------------------------------------------------------------
    // Genesis loader
    // ---------------------------------------------------------------------------------------

    /// @dev Writes every yaml account into local state: code, nonce, balance and storage
    function _loadGenesisYaml() internal {
        string memory path = string.concat(vm.projectRoot(), "/deployments/genesis/precompile-config.yaml");
        vm.closeFile(path);
        address account;
        while (true) {
            string memory line = vm.readLine(path);
            if (bytes(line).length == 0) break;
            if (line.startsWith('"0x')) {
                account = vm.parseAddress(line.slice(1, 43));
                ++loadedAccounts;
            } else if (line.startsWith("  nonce: ")) {
                vm.setNonce(account, uint64(vm.parseUint(line.slice(9))));
            } else if (line.startsWith("  balance: ")) {
                vm.deal(account, vm.parseUint(line.slice(11)));
            } else if (line.startsWith("  code: ")) {
                vm.etch(account, vm.parseBytes(line.slice(8).replace('"', "")));
            } else if (line.startsWith('    "')) {
                string[] memory parts = vm.split(line, '"');
                vm.store(account, vm.parseBytes32(parts[1]), vm.parseBytes32(parts[3]));
            }
        }
        vm.closeFile(path);
    }
}

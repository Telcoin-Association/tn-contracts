// SPDX-License-Identifier: MIT or Apache-2.0
pragma solidity 0.8.35;

/// @title Safe Genesis Spec
/// @notice What every Telcoin Network Safe in mainnet genesis must look like: the governance
///         Safe, the ten validator Safes and the ten reserve Safes. All of them share one set of
///         owners and one threshold.
/// @dev `script/GenerateGenesisPrecompileConfig.s.sol` keeps its own copy of the owners and
///      threshold (`_setGovernanceSafeConfig`), so genesis generation stays untouched.
///      `test/genesis/GenesisAddressBook.t.sol` asserts the two copies are equal, so they
///      cannot drift. Addresses live in `deployments-mainnet.json` (`Safe`, `safeV141`,
///      `safeV150`, `tnSafes`), not here.
library SafeGenesisSpec {
    uint256 internal constant THRESHOLD = 3;
    uint256 internal constant OWNER_COUNT = 7;

    /// @dev Safe v1.4.1 / v1.5.0 storage layout: the singleton is in slot 0
    bytes32 internal constant SINGLETON_SLOT = bytes32(uint256(0));
    bytes32 internal constant FALLBACK_HANDLER_SLOT = keccak256("fallback_manager.handler.address");
    bytes32 internal constant GUARD_SLOT = keccak256("guard_manager.guard.address");
    /// @dev Added in v1.5.0; always empty on v1.4.1
    bytes32 internal constant MODULE_GUARD_SLOT = keccak256("module_manager.module_guard.address");
    /// @dev A Safe's EIP-712 domain has no name or version, only the chain id and the Safe
    bytes32 internal constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    address internal constant SENTINEL = address(0x1);

    /// @notice The owners, in the order `Safe.getOwners()` returns them for a genesis Safe
    function owners() internal pure returns (address[] memory list) {
        list = new address[](OWNER_COUNT);
        list[0] = 0x2358CF87e62618663E781CE52EE7a7F777aC4e65;
        list[1] = 0x389C4bd707FAb237578A9603F55A02554CAa034b;
        list[2] = 0xDE5346d15Dc5e0D7b3bE7feFF5d96f548c321e88;
        list[3] = 0xB5DfE3a88c77a885362a9616405EAAbb5e0dB280;
        list[4] = 0xDCe4Ef7679E8A81EEE8c71917b21EbbCef45B5BA;
        list[5] = 0xa21B09Ff93A6ffc466F9d2D979fb2268fDaff248;
        list[6] = 0x5b9e70501a845FA8105B2f8228a0d243A98d97Fc;
    }

    /// @notice The EIP-712 domain separator `safe` must report on chain `chainId`
    function domainSeparator(uint256 chainId, address safe) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, chainId, safe));
    }
}

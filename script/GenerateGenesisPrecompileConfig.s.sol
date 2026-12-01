// SPDX-License-Identifier: MIT or Apache-2.0
pragma solidity 0.8.35;

import "forge-std/Test.sol";
import {Script} from "forge-std/Script.sol";
import {Deployments} from "../deployments/Deployments.sol";
import {GenesisPrecompiler} from "../deployments/genesis/GenesisPrecompiler.sol";
import {Safe} from "safe-contracts/contracts/Safe.sol";
import {SafeProxyFactory} from "safe-contracts/contracts/proxies/SafeProxyFactory.sol";
import {CompatibilityFallbackHandler} from "safe-contracts/contracts/handler/CompatibilityFallbackHandler.sol";
import {WTEL} from "../src/WTEL.sol";

/// @title Genesis Precompile Config Generator
/// @notice Generates a yaml file comprising the storage slots and their values
/// Used by Telcoin-Network protocol to instantiate the contracts with required configuration at genesis

/// @dev The Safe suite is NOT compiled from `lib/safe-contracts`: canonical Safe v1.4.1
/// was built with solc 0.7.6, and recompiling the same source with this repo's toolchain
/// yields byte-different contracts. `SafeProxyFactory` derives proxy addresses via CREATE2
/// over its embedded proxy creation code, so non-canonical factory bytes break cross-chain
/// counterfactual Safe addresses on TN. Instead, byte-exact runtime bytecode captured from
/// the live Ethereum mainnet deployments is vendored under
/// `deployments/genesis/canonical-bytecode/` (provenance + hashes in its README) and etched
/// at the canonical addresses, mirroring how Multicall3 and the Arachnid factory are
/// already handled below.

/// @dev The other third-party contracts etched here (the Safe v1.3.0 and v1.5.0 suites, the Safe passkey
/// and 4337 modules, CreateX, the ERC-4337 EntryPoints and Permit2) follow the same rule:
/// wallets, SDKs and bundlers hardcode their addresses, so genesis carries the exact bytes those
/// addresses hold on Ethereum mainnet, from the same vendored directory.

/// @dev Usage: `forge script script/GenerateGenesisPrecompileConfig.s.sol -vvvv`
contract GenerateGenesisPrecompileConfig is GenesisPrecompiler, Script {
    Deployments deployments;
    string root;
    string dest;
    string fileName = "/deployments/genesis/precompile-config.yaml";
    string bytecodeDir = "/deployments/genesis/canonical-bytecode/";
    /// @dev The validator Safe addresses in validator order, read by the node's genesis tooling
    string validatorSafesFileName = "/deployments/genesis/validator-safes.yaml";

    // ---------------------------------------------------------------------
    // Canonical Safe v1.4.1 suite — addresses identical on all EVM chains
    // ---------------------------------------------------------------------

    address constant SAFE_SINGLETON = 0x41675C099F32341bf84BFc5382aF534df5C7461a;
    address constant SAFE_L2_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address constant SAFE_PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address constant SAFE_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    address constant SAFE_TO_L2_SETUP = 0xBD89A1CE4DDe368FFAB0eC35506eEcE0b1fFdc54;
    address constant SAFE_MULTI_SEND = 0x38869bf66a61cF6bDB996A6aE40D5853Fd43B526;
    address constant SAFE_MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;
    address constant SAFE_SIGN_MESSAGE_LIB = 0xd53cd0aB83D845Ac265BE939c57F53AD838012c9;
    address constant SAFE_CREATE_CALL = 0x9b35Af71d77eaf8d7e40252370304687390A1A52;
    address constant SAFE_SIMULATE_TX_ACCESSOR = 0x3d4BA2E0884aa488718476ca2FB8Efc291A46199;
    address constant SAFE_SINGLETON_FACTORY = 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7;
    address constant SAFE_MIGRATION = 0x526643F69b81B008F46d95CD5ced5eC0edFFDaC6;
    address constant SAFE_TO_L2_MIGRATION = 0xfF83F6335d8930cBad1c0D439A841f01888D9f69;

    /// @dev keccak256 of the vendored runtime bytecode; asserted before etching
    bytes32 constant SAFE_CODEHASH = 0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4;
    bytes32 constant SAFE_L2_CODEHASH = 0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff;
    bytes32 constant SAFE_PROXY_FACTORY_CODEHASH =
        0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317;
    bytes32 constant SAFE_FALLBACK_HANDLER_CODEHASH =
        0x7c6007a5d711cea8dfd5d91f5940ec29c7f200fe511eb1fc1397b367af3c42f9;
    bytes32 constant SAFE_TO_L2_SETUP_CODEHASH =
        0x2f25df28caf984366ee584e13241707e85dcd5a6ea0c14267928dafc1fd6274b;
    bytes32 constant SAFE_MULTI_SEND_CODEHASH =
        0x0e4f7fc66550a322d1e7688e181b75e217e662a4f3f4d6a29b22bc61217c4b77;
    bytes32 constant SAFE_MULTI_SEND_CALL_ONLY_CODEHASH =
        0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939;
    bytes32 constant SAFE_SIGN_MESSAGE_LIB_CODEHASH =
        0x525c754a46b79e05543a59bb61e8de3c9eee0d955a59352409cbe67ea1077528;
    bytes32 constant SAFE_CREATE_CALL_CODEHASH =
        0x2b3060c55fcb8275653e99ad511a71f67ba76934ed66a7d74d6e68b52afff889;
    bytes32 constant SAFE_SIMULATE_TX_ACCESSOR_CODEHASH =
        0x91f82615581fc73b190b83d72e883608b25e392f72322035df1b13d51766cf8d;
    bytes32 constant SAFE_SINGLETON_FACTORY_CODEHASH =
        0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989;
    bytes32 constant SAFE_MIGRATION_CODEHASH =
        0xc00d7921460cd5a05393e7772e634bd7d212f356356aa3a77f0120a9b8e25e99;
    bytes32 constant SAFE_TO_L2_MIGRATION_CODEHASH =
        0xa83e7be2fa20c96dc9575e3937239d552f3831ea437d7c96397eec8736f0cba0;

    // ---------------------------------------------------------------------
    // Safe passkey module (safe-modules `modules/passkey` v0.2.1) and its
    // P-256 verifiers — addresses identical on all EVM chains
    // ---------------------------------------------------------------------

    address constant SAFE_WEBAUTHN_SIGNER_FACTORY = 0x1d31F259eE307358a26dFb23EB365939E8641195;
    address constant SAFE_WEBAUTHN_SIGNER_SINGLETON = 0x4E27b51350e6c2083EE19011120F50DAfEc5CA50;
    address constant DAIMO_P256_VERIFIER = 0xc2b78104907F722DABAc4C69f826a522B2754De4;
    address constant FCL_P256_VERIFIER = 0xA86e0054C51E4894D88762a017ECc5E5235f5DBA;
    address constant SAFE_WEBAUTHN_SHARED_SIGNER = 0x94a4F6affBd8975951142c3999aEAB7ecee555c2;

    /// @dev keccak256 of the vendored runtime bytecode; asserted before etching
    bytes32 constant SAFE_WEBAUTHN_SIGNER_FACTORY_CODEHASH =
        0x655b1f71eedf5aa223c8a7f5fc70f140a6475259a030829bc731642e181e4853;
    bytes32 constant SAFE_WEBAUTHN_SIGNER_SINGLETON_CODEHASH =
        0x2f10c1deb6dc4c1756da418188d9a5c46ebb9c63080bc7906512f5e8539b2aff;
    bytes32 constant DAIMO_P256_VERIFIER_CODEHASH = 0x3cd725b6ba67b40b7979190c41a015e82cf21e098eb61832ba623f8538bab7fc;
    bytes32 constant FCL_P256_VERIFIER_CODEHASH = 0xa493dea44e0b8e3b88da6da9fe4447abeefef94ab58ae0b2e001504a38203e80;
    bytes32 constant SAFE_WEBAUTHN_SHARED_SIGNER_CODEHASH =
        0xeaa32d0280053e2feea48a7c3fa15a535cd07c23ff60c9469cfa1999533e9332;

    // ---------------------------------------------------------------------
    // Canonical Safe v1.3.0 suite. The singletons and MultiSendCallOnly also
    // live at a second, "eip155" address (deployed through the Safe Singleton
    // Factory instead of the Arachnid proxy) with identical bytes; MultiSend
    // bakes its own address, so its eip155 copy has its own bytes
    // ---------------------------------------------------------------------

    address constant SAFE_V130_SINGLETON = 0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552;
    address constant SAFE_V130_L2_SINGLETON = 0x3E5c63644E683549055b9Be8653de26E0B4CD36E;
    address constant SAFE_V130_EIP155_SINGLETON = 0x69f4D1788e39c87893C980c06EdF4b7f686e2938;
    address constant SAFE_V130_EIP155_L2_SINGLETON = 0xfb1bffC9d739B8D520DaF37dF666da4C687191EA;
    address constant SAFE_V130_PROXY_FACTORY = 0xa6B71E26C5e0845f74c812102Ca7114b6a896AB2;
    address constant SAFE_V130_FALLBACK_HANDLER = 0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4;
    address constant SAFE_V130_MULTI_SEND = 0xA238CBeb142c10Ef7Ad8442C6D1f9E89e07e7761;
    address constant SAFE_V130_EIP155_MULTI_SEND = 0x998739BFdAAdde7C933B942a68053933098f9EDa;
    address constant SAFE_V130_MULTI_SEND_CALL_ONLY = 0x40A2aCCbd92BCA938b02010E17A5b8929b49130D;
    address constant SAFE_V130_EIP155_MULTI_SEND_CALL_ONLY = 0xA1dabEF33b3B82c7814B6D82A79e50F4AC44102B;
    address constant SAFE_V130_SIGN_MESSAGE_LIB = 0xA65387F16B013cf2Af4605Ad8aA5ec25a2cbA3a2;
    address constant SAFE_V130_CREATE_CALL = 0x7cbB62EaA69F79e6873cD1ecB2392971036cFAa4;
    address constant SAFE_V130_SIMULATE_TX_ACCESSOR = 0x59AD6735bCd8152B84860Cb256dD9e96b85F69Da;

    /// @dev keccak256 of the vendored runtime bytecode; asserted before etching
    bytes32 constant SAFE_V130_CODEHASH = 0xbba688fbdb21ad2bb58bc320638b43d94e7d100f6f3ebaab0a4e4de6304b1c2e;
    bytes32 constant SAFE_V130_L2_CODEHASH = 0x21842597390c4c6e3c1239e434a682b054bd9548eee5e9b1d6a4482731023c0f;
    bytes32 constant SAFE_V130_PROXY_FACTORY_CODEHASH =
        0x337d7f54be11b6ed55fef7b667ea5488db53db8320a05d1146aa4bd169a39a9b;
    bytes32 constant SAFE_V130_FALLBACK_HANDLER_CODEHASH =
        0x03e69f7ce809e81687c69b19a7d7cca45b6d551ffdec73d9bb87178476de1abf;
    bytes32 constant SAFE_V130_MULTI_SEND_CODEHASH = 0x0208282bd262360d0320862c5ac70f375f5ed3b9d89a83a615b4d398415bdc83;
    bytes32 constant SAFE_V130_EIP155_MULTI_SEND_CODEHASH =
        0x81db0e4afdf5178583537b58c5ad403bd47a4ac7f9bde2442ef3e341d433126a;
    bytes32 constant SAFE_V130_MULTI_SEND_CALL_ONLY_CODEHASH =
        0xa9865ac2d9c7a1591619b188c4d88167b50df6cc0c5327fcbd1c8c75f7c066ad;
    bytes32 constant SAFE_V130_SIGN_MESSAGE_LIB_CODEHASH =
        0x3ac65dea3cc9dd0d7b7b800f834e3d73415b4e944bb94555c3e4a08fb137e918;
    bytes32 constant SAFE_V130_CREATE_CALL_CODEHASH =
        0x8155d988823a4f6f1bcbc76a64af8e510c4ce68819290d43cf24956bd24dee82;
    bytes32 constant SAFE_V130_SIMULATE_TX_ACCESSOR_CODEHASH =
        0xb3fb9763869f2c09a2ac5a425d2dd6060bf7ef46b3899049d71a711e71e00f04;

    // ---------------------------------------------------------------------
    // Canonical Safe v1.5.0 suite, deployed through the Safe Singleton Factory
    // with salt 0 — addresses identical on all EVM chains
    // ---------------------------------------------------------------------

    address constant SAFE_V150_SINGLETON = 0xFf51A5898e281Db6DfC7855790607438dF2ca44b;
    address constant SAFE_V150_L2_SINGLETON = 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e;
    address constant SAFE_V150_PROXY_FACTORY = 0x14F2982D601c9458F93bd70B218933A6f8165e7b;
    address constant SAFE_V150_FALLBACK_HANDLER = 0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4;
    address constant SAFE_V150_TOKEN_CALLBACK_HANDLER = 0x54e86d004d71a8D2112ec75FaCE57D730b0433F3;
    address constant SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER = 0x85a8ca358D388530ad0fB95D0cb89Dd44Fc242c3;
    address constant SAFE_V150_TO_L2_SETUP = 0x900C7589200010D6C6eCaaE5B06EBe653bc2D82a;
    address constant SAFE_V150_MULTI_SEND = 0x218543288004CD07832472D464648173c77D7eB7;
    address constant SAFE_V150_MULTI_SEND_CALL_ONLY = 0xA83c336B20401Af773B6219BA5027174338D1836;
    address constant SAFE_V150_SIGN_MESSAGE_LIB = 0x4FfeF8222648872B3dE295Ba1e49110E61f5b5aa;
    address constant SAFE_V150_CREATE_CALL = 0x2Ef5ECfbea521449E4De05EDB1ce63B75eDA90B4;
    address constant SAFE_V150_SIMULATE_TX_ACCESSOR = 0x07EfA797c55B5DdE3698d876b277aBb6B893654C;
    address constant SAFE_V150_MIGRATION = 0x6439e7ABD8Bb915A5263094784C5CF561c4172AC;

    /// @dev keccak256 of the vendored runtime bytecode; asserted before etching
    bytes32 constant SAFE_V150_CODEHASH = 0xdda019cbd7c867a533a2a86e5c53434fdc50b13122b5a5ddb4a8df61b31c20f2;
    bytes32 constant SAFE_V150_L2_CODEHASH = 0x180193227186ccb85316c94db1f0d156ed932b14712cfaac78901899178572dc;
    bytes32 constant SAFE_V150_PROXY_FACTORY_CODEHASH =
        0x967dae4cda22b0c9ef7f31b010bdc1ceb0af9904b0c3dc060b5302e4c18a4529;
    bytes32 constant SAFE_V150_FALLBACK_HANDLER_CODEHASH =
        0x3c6a85bcf7b563daa624b884b4e9a1b9fa5371edde7be945d998071a48f28bbc;
    bytes32 constant SAFE_V150_TOKEN_CALLBACK_HANDLER_CODEHASH =
        0xcbc723172700efa52cc33ee26c7fc7e284edc8097f9dc307857fe525fec98cd8;
    bytes32 constant SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER_CODEHASH =
        0xba5bafdfba82e226b6dc8ae29bedf5026bd854ab4bee00128ca322717a5f2acf;
    bytes32 constant SAFE_V150_TO_L2_SETUP_CODEHASH =
        0xf6034d841bcbff8912aa55526b0f1609212536aaf60bb16f5e8a269a4ab38f18;
    bytes32 constant SAFE_V150_MULTI_SEND_CODEHASH = 0xca1147a12963172a93910c5cb2bfa5ad0e941c7f03fc7eb017dd06a8ea4e5604;
    bytes32 constant SAFE_V150_MULTI_SEND_CALL_ONLY_CODEHASH =
        0xcdbdcec38d2f1c7d961b0029ff8416b7e86e9974d6f0e9c9580c7d17fcfb6663;
    bytes32 constant SAFE_V150_SIGN_MESSAGE_LIB_CODEHASH =
        0xd61840855da008da59a00fc03fb71455b4f70bdca1f56f9504f072ed8d90c50e;
    bytes32 constant SAFE_V150_CREATE_CALL_CODEHASH =
        0x6b7d8d29bdf7004c4617d95041923774f3f7e74b056bff55c1861c9ec92ce54f;
    bytes32 constant SAFE_V150_SIMULATE_TX_ACCESSOR_CODEHASH =
        0x706db4bb6151f75a5b3845724174e201c59046dfbe65b4e5909ad4b88f8f752d;
    bytes32 constant SAFE_V150_MIGRATION_CODEHASH = 0x52d7472fa02c3a574544f9b5a4ed4c7777e4e3315217e368926b51e1cc6014ea;

    // ---------------------------------------------------------------------
    // CreateX, ERC-4337 EntryPoints, Permit2 and the Safe 4337 module
    // (safe-modules `modules/4337` v0.3.0), addresses identical on all EVM chains
    // ---------------------------------------------------------------------

    address constant CREATEX = 0xba5Ed099633D3B313e4D5F7bdc1305d3c28ba5Ed;
    /// @dev Signer of CreateX's presigned nonce-0 deployment transaction
    address constant CREATEX_DEPLOYER = 0xeD456e05CaAb11d66C4c797dD6c1D6f9A7F352b5;

    address constant ENTRY_POINT_V06 = 0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789;
    address constant SENDER_CREATOR_V06 = 0x7fc98430eAEdbb6070B35B39D798725049088348;
    address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address constant SENDER_CREATOR_V07 = 0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C;
    address constant ENTRY_POINT_V08 = 0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108;
    address constant SENDER_CREATOR_V08 = 0x449ED7C3e6Fee6a97311d4b55475DF59C44AdD33;

    address constant PERMIT2 = 0x000000000022D473030F116dDEE9F6B43aC78BA3;

    address constant SAFE_4337_MODULE = 0x75cf11467937ce3F2f357CE24ffc3DBF8fD5c226;
    address constant SAFE_MODULE_SETUP = 0x2dd68b007B46fBe91B9A7c3EDa5A7a1063cB5b47;

    /// @dev keccak256 of the vendored runtime bytecode; asserted before etching
    bytes32 constant CREATEX_CODEHASH = 0xbd8a7ea8cfca7b4e5f5041d7d4b17bc317c5ce42cfbc42066a00cf26b43eb53f;
    bytes32 constant ENTRY_POINT_V06_CODEHASH = 0xc93c806e738300b5357ecdc2e971d6438d34d8e4e17b99b758b1f9cac91c8e70;
    bytes32 constant SENDER_CREATOR_V06_CODEHASH = 0xae818091eaaf1b6175ee41472359a689f3823d0908a41e2e5c4ad508f2fc04a3;
    bytes32 constant ENTRY_POINT_V07_CODEHASH = 0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58;
    bytes32 constant SENDER_CREATOR_V07_CODEHASH = 0x283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689;
    bytes32 constant ENTRY_POINT_V08_CODEHASH = 0x44e632a24c6f2600cbd5b5b8b4c2d372359112c8b5774297f5fd0a9e64f11f86;
    bytes32 constant SENDER_CREATOR_V08_CODEHASH = 0xc69a1b3a000d570bc86eb096ee63a9014a17951ad616d720882ec61432b00fcf;
    bytes32 constant PERMIT2_CODEHASH = 0xc67d1657868aa5146eaf24fb879fb1fdec3d2d493b3683a61c9c2f4fb2851131;
    bytes32 constant SAFE_4337_MODULE_CODEHASH = 0x2aea997c4e3cf0e2f333025372e219abcfde81c21fc2f8fb066414a5685dd3e0;
    bytes32 constant SAFE_MODULE_SETUP_CODEHASH = 0xaf2d170bb766d2773c3fa88717f5b3599827478074d3767d1dee55e5c2f3fbcb;

    /// @dev Safe/SafeL2 `threshold` storage slot; constructors set it to 1 so the
    /// singleton itself can never be `setup()`-hijacked — replicated here since
    /// etched code never runs a constructor
    bytes32 constant SAFE_THRESHOLD_SLOT = bytes32(uint256(4));

    /// @dev EIP-161 initial nonce for a contract account. Every predeploy below exists as a real
    /// deployment on Ethereum/Sepolia/Base carrying nonce >= 1, and genesis mirrors that so TN
    /// behaves identically. This is not cosmetic for all of them: `CreateCall.performCreate`
    /// invoked directly does a CREATE from `CreateCall`'s own account, and a Safe that
    /// delegatecalls it — the governance Safe included — does a CREATE from the Safe's account.
    /// Both derive the new address from `keccak256(rlp([account, nonce]))`, so leaving these at 0
    /// would shift every such deployment one nonce off the address the identical call produces on
    /// any other chain. CREATE2 deployers (`SafeProxyFactory`, `SafeSingletonFactory`) do not read
    /// the nonce, but carry the same value for consistency.
    uint64 constant PREDEPLOY_NONCE = 1;

    /// @dev `SafeWebAuthnSignerFactory`'s constructor CREATEs `SafeWebAuthnSignerSingleton` at
    /// `CREATE(factory, nonce 1)`, so on every chain the factory leaves its constructor at nonce 2.
    /// Genesis mirrors that post-constructor state: at `PREDEPLOY_NONCE`, a later CREATE from the
    /// factory would derive the singleton's address again and collide with it. The factory's
    /// runtime only CREATE2s (`createSigner`), which ignores the nonce, so the value is for
    /// fidelity and collision safety rather than behavior
    uint64 constant SAFE_WEBAUTHN_SIGNER_FACTORY_NONCE = 2;

    /// @dev Each EntryPoint's constructor CREATEs its `SenderCreator` at `CREATE(entryPoint, nonce 1)`
    /// and keeps that address as an immutable, so every EntryPoint leaves its constructor at nonce 2.
    /// Genesis mirrors that post-constructor state for the same reason as
    /// `SAFE_WEBAUTHN_SIGNER_FACTORY_NONCE`: at nonce 1 a later CREATE from the EntryPoint would
    /// derive its SenderCreator's address again. The runtimes never CREATE, so the value is for
    /// fidelity and collision safety rather than behavior
    uint64 constant ENTRY_POINT_NONCE = 2;

    /// @dev OpenZeppelin `ReentrancyGuard._status` in EntryPoint v0.6 and v0.7 (after
    /// `StakeManager.deposits` and `NonceManager.nonceSequenceNumber`). Their constructors set it to
    /// `NOT_ENTERED = 1`, which etched code never runs. v0.8 uses the transient-storage guard and
    /// stores nothing
    bytes32 constant ENTRY_POINT_REENTRANCY_STATUS_SLOT = bytes32(uint256(2));

    uint256 sharedBalance = 0;

    /// @dev The TEL total supply, 100,000,000,000 TEL, all of it allocated at genesis. The node's TEL
    /// precompile returns it from `totalSupply()`, reading it from `TEL_TOTAL_SUPPLY_SLOT` of the TEL
    /// precompile account, which `instantiateTelPrecompile` writes
    uint256 constant TEL_TOTAL_SUPPLY = 100_000_000_000e18;

    /// @dev The node's `TOTAL_SUPPLY_SLOT`: the plain storage slot 100 of the TEL precompile account
    /// `0x…07e1`, where the node's TEL precompile keeps the total supply, in wei
    bytes32 constant TEL_TOTAL_SUPPLY_SLOT = bytes32(uint256(100));

    /// @dev The TEL the node's genesis ceremony allocates outside this file, 75,010,000 TEL: the ten
    /// genesis validators' stakes of 1,000,000 TEL each in the ConsensusRegistry, 65,000,000 TEL on the
    /// Issuance contract, and 5,000 TEL to each of the two LayerZero bridge accounts. A change to any of
    /// these in the node's ceremony needs the same change here
    uint256 constant NODE_GENESIS_ALLOCATION = 75_010_000e18;

    /// @dev TEL genesis allocation to the governance Safe: the part of `TEL_TOTAL_SUPPLY` that no other
    /// genesis account holds, 99,914,983,000 TEL. It is derived rather than typed, so that the node's
    /// allocation and this file's balances sum to exactly the total supply, and a change to the reserve
    /// Safes' or the Safe owners' balances moves the governance Safe's by the same amount
    uint256 public constant governanceInitialBalance = TEL_TOTAL_SUPPLY - NODE_GENESIS_ALLOCATION
        - (RESERVE_SAFE_COUNT * RESERVE_SAFE_BALANCE) - (SAFE_OWNER_COUNT * SAFE_OWNER_BALANCE);

    /// @dev TEL genesis allocation to each Safe owner. A Safe never pays the gas of its own
    /// `execTransaction`; the account that submits it does, so each owner of the governance, validator
    /// and reserve Safes is funded to submit their transactions from block 0
    uint256 constant SAFE_OWNER_BALANCE = 1000e18;

    /// @dev The number of Safe owners, the length of the `safeOwners` list `_setGovernanceSafeConfig`
    /// builds. `governanceInitialBalance` subtracts `SAFE_OWNER_COUNT` owners at `SAFE_OWNER_BALANCE`
    /// each, and `fundSafeOwners` asserts that it funds exactly this many
    uint256 constant SAFE_OWNER_COUNT = 7;

    /// @dev Each genesis validator is staked under its own Safe; validator `i` is assigned
    /// `VALIDATOR_SAFE_BASE + i`, from `0x…07a00005eed0` through `0x…07a00005eed9`
    uint256 constant VALIDATOR_SAFE_COUNT = 10;
    address constant VALIDATOR_SAFE_BASE = 0x000000000000000000000000000007A00005EED0;

    /// @dev Reserve Safes for the next ten validators that join after genesis. They are not staked at
    /// genesis: each holds exactly the 1,000,000 TEL stake, so its owners can stake a new validator
    /// from it. Nothing is added for gas: the account that submits a Safe transaction pays its gas,
    /// not the Safe. Reserve Safe `i` is assigned `RESERVE_SAFE_BASE + i`, from `0x…07310005eed0`
    /// through `0x…07310005eed9`, and is configured exactly like a validator Safe
    uint256 constant RESERVE_SAFE_COUNT = 10;
    address constant RESERVE_SAFE_BASE = 0x000000000000000000000000000007310005eED0;
    uint256 constant RESERVE_SAFE_BALANCE = 1_000_000e18;

    /// @dev `FallbackManager.FALLBACK_HANDLER_STORAGE_SLOT`, the same in Safe v1.4.1 and v1.5.0
    bytes32 constant SAFE_FALLBACK_HANDLER_SLOT = keccak256("fallback_manager.handler.address");

    // Safe infrastructure
    Safe safeImpl;
    SafeProxyFactory safeProxyFactory;
    CompatibilityFallbackHandler compatibilityFallbackHandler;
    Safe governanceSafe;
    address[] safeOwners;
    uint256 safeThreshold;

    // Wrapped TEL, genesis-assigned at the 0x...37e1 vanity address
    WTEL wTEL;

    function setUp() public {
        root = vm.projectRoot();
        dest = string.concat(root, fileName);
        // genesis-assigned addresses are identical on every network, and the mainnet
        // file holds exactly those, making it the genesis source of truth
        string memory path = string.concat(root, "/deployments/deployments-mainnet.json");
        string memory json = vm.readFile(path);
        bytes memory data = vm.parseJson(json);
        deployments = abi.decode(data, (Deployments));

        safeImpl = Safe(payable(deployments.SafeImpl));
        safeProxyFactory = SafeProxyFactory(deployments.SafeProxyFactory);
        compatibilityFallbackHandler = CompatibilityFallbackHandler(deployments.CompatibilityFallbackHandler);
        governanceSafe = Safe(payable(deployments.Safe));
        wTEL = WTEL(payable(deployments.WTEL));

        // guard against deployments-mainnet.json drifting from the canonical addresses
        assertEq(address(safeImpl), SAFE_SINGLETON);
        assertEq(address(safeProxyFactory), SAFE_PROXY_FACTORY);
        assertEq(address(compatibilityFallbackHandler), SAFE_FALLBACK_HANDLER);
        assertEq(deployments.CreateX, CREATEX);
        assertEq(deployments.uniswapV4.Permit2, PERMIT2);
        assertEq(deployments.erc4337.EntryPointV06, ENTRY_POINT_V06);
        assertEq(deployments.erc4337.EntryPointV07, ENTRY_POINT_V07);
        assertEq(deployments.erc4337.EntryPointV08, ENTRY_POINT_V08);
        assertEq(deployments.safeV130.GnosisSafe, SAFE_V130_SINGLETON);
        assertEq(deployments.safeV130.GnosisSafeL2, SAFE_V130_L2_SINGLETON);
        assertEq(deployments.safeV130.GnosisSafeProxyFactory, SAFE_V130_PROXY_FACTORY);
        assertEq(deployments.safeV130.CompatibilityFallbackHandler, SAFE_V130_FALLBACK_HANDLER);
        assertEq(deployments.safeV130.MultiSend, SAFE_V130_MULTI_SEND);
        assertEq(deployments.safeV130.MultiSendCallOnly, SAFE_V130_MULTI_SEND_CALL_ONLY);
        assertEq(deployments.safeV130.SignMessageLib, SAFE_V130_SIGN_MESSAGE_LIB);
        assertEq(deployments.safeV130.CreateCall, SAFE_V130_CREATE_CALL);
        assertEq(deployments.safeV130.SimulateTxAccessor, SAFE_V130_SIMULATE_TX_ACCESSOR);

        _setGovernanceSafeConfig();
    }

    function run() public {
        vm.startBroadcast();

        // initialize clean yaml file
        if (vm.exists(dest)) vm.removeFile(dest);
        vm.writeLine(dest, "---"); // indicate yaml format

        // safe impl (has storage)
        address simulatedSafeImpl = address(instantiateSafeImpl());
        assertTrue(
            yamlAppendGenesisAccount(
                dest, simulatedSafeImpl, address(safeImpl), PREDEPLOY_NONCE, sharedBalance, "safe impl"
            )
        );

        // safe proxy factory (no storage)
        address simulatedSafeFactory = address(instantiateSafeProxyFactory());
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedSafeFactory,
                address(safeProxyFactory),
                PREDEPLOY_NONCE,
                sharedBalance,
                "safe proxy factory"
            )
        );

        // compatibility fallback handler (no storage), pinned to the canonical Safe v1.4.1
        // address so Safe tooling that defaults the fallback handler resolves it on TN
        address simulatedFallbackHandler = address(instantiateCompatibilityFallbackHandler());
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedFallbackHandler,
                address(compatibilityFallbackHandler),
                PREDEPLOY_NONCE,
                sharedBalance,
                "compatibility fallback handler"
            )
        );

        // safe l2 impl (has storage) — event-emitting singleton flavor; SafeToL2Setup
        // switches counterfactual Safes to it during setup on non-mainnet chains
        address simulatedSafeL2 = instantiateSafeL2();
        assertTrue(
            yamlAppendGenesisAccount(
                dest, simulatedSafeL2, SAFE_L2_SINGLETON, PREDEPLOY_NONCE, sharedBalance, "safe l2 impl"
            )
        );

        // safe to l2 setup (no storage) — required by counterfactual (multichain)
        // Safe creations: Safe v1.4.1 `setupModules` reverts GS002 unless the
        // initializer's delegatecall target has code
        address simulatedToL2Setup = instantiateSafeToL2Setup();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedToL2Setup, SAFE_TO_L2_SETUP, PREDEPLOY_NONCE, sharedBalance, "safe to l2 setup"
            )
        );

        // multisend + multisend call only (no storage) — Safe batched transactions
        address simulatedMultiSend = instantiateMultiSend();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedMultiSend, SAFE_MULTI_SEND, PREDEPLOY_NONCE, sharedBalance, "multisend"
            )
        );
        address simulatedMultiSendCallOnly = instantiateMultiSendCallOnly();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedMultiSendCallOnly,
                SAFE_MULTI_SEND_CALL_ONLY,
                PREDEPLOY_NONCE,
                sharedBalance,
                "multisend call only"
            )
        );

        // sign message lib + create call (no storage) — remaining canonical Safe libs
        address simulatedSignMessageLib = instantiateSignMessageLib();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedSignMessageLib, SAFE_SIGN_MESSAGE_LIB, PREDEPLOY_NONCE, sharedBalance, "sign message lib"
            )
        );
        address simulatedCreateCall = instantiateCreateCall();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedCreateCall, SAFE_CREATE_CALL, PREDEPLOY_NONCE, sharedBalance, "create call"
            )
        );

        // simulate tx accessor (no storage) — used by Safe SDK/UI transaction simulation
        // via CompatibilityFallbackHandler.simulate
        address simulatedSimulateTxAccessor = instantiateSimulateTxAccessor();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedSimulateTxAccessor,
                SAFE_SIMULATE_TX_ACCESSOR,
                PREDEPLOY_NONCE,
                sharedBalance,
                "simulate tx accessor"
            )
        );

        // safe singleton factory (no storage) — Safe's deterministic CREATE2 factory;
        // lets future canonical Safe contracts be deployed permissionlessly at
        // byte-exact parity addresses without another genesis change. It only ever
        // CREATE2s, so its nonce is never read for address derivation
        address simulatedSingletonFactory = instantiateSafeSingletonFactory();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedSingletonFactory,
                SAFE_SINGLETON_FACTORY,
                PREDEPLOY_NONCE,
                sharedBalance,
                "safe singleton factory (create2)"
            )
        );

        // singleton factory's deployer EOA: mark its nonce-0 presigned deployment tx as
        // spent, mirroring the multicall/arachnid entries below. Unlike those two this is
        // not a Nick's-method keyless address — Safe holds the key and signs one
        // deployment tx per chain (safe-global/safe-singleton-factory) — so the burn
        // guards against a chain-id-matching replay rather than an unowned presigned tx
        vm.writeLine(
            dest,
            '"0xE1CB04A0fA36DdD16a06ea828007E35e1a3cBC37": # use nonce 0 for creating 0x914d7Fec6aaC8cd542e72Bca78B30650d45643d7'
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");

        // migration helpers (no storage) — delegatecall libraries a Safe uses to move
        // between singletons. SafeMigration bakes `address(this)`, the Safe singleton,
        // the SafeL2 singleton and the fallback handler into its runtime bytes as
        // immutables; SafeToL2Migration bakes only `address(this)`. All referenced
        // addresses are canonical predeploys above, so the mainnet-captured bytes stay
        // valid here
        address simulatedSafeMigration = instantiateSafeMigration();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedSafeMigration, SAFE_MIGRATION, PREDEPLOY_NONCE, sharedBalance, "safe migration"
            )
        );
        address simulatedSafeToL2Migration = instantiateSafeToL2Migration();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedSafeToL2Migration,
                SAFE_TO_L2_MIGRATION,
                PREDEPLOY_NONCE,
                sharedBalance,
                "safe to l2 migration"
            )
        );

        // safe passkey module (no storage) — WebAuthn/P-256 Safe owners. A passkey signer
        // is a CREATE2 proxy of the singleton whose address (`getSigner`) depends only on
        // the factory's bytes, the singleton address, the key and the `verifiers` word, so
        // byte-exact bytes at the canonical addresses make a signer address computed
        // off-chain valid on TN too. The factory is written at nonce 2, not
        // PREDEPLOY_NONCE: its constructor CREATEd the singleton at nonce 1
        address simulatedWebAuthnSignerFactory = instantiateSafeWebAuthnSignerFactory();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedWebAuthnSignerFactory,
                SAFE_WEBAUTHN_SIGNER_FACTORY,
                SAFE_WEBAUTHN_SIGNER_FACTORY_NONCE,
                sharedBalance,
                "safe webauthn signer factory (nonce 2: its constructor CREATEd the singleton at nonce 1)"
            )
        );
        address simulatedWebAuthnSignerSingleton = instantiateSafeWebAuthnSignerSingleton();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedWebAuthnSignerSingleton,
                SAFE_WEBAUTHN_SIGNER_SINGLETON,
                PREDEPLOY_NONCE,
                sharedBalance,
                "safe webauthn signer singleton"
            )
        );

        // P-256 verifiers (no storage) — pure contracts a passkey signer falls back to
        // when the chain has no P-256 precompile at 0x100 (TN has none today). Daimo is
        // the fallback Safe tooling configures; FCL is carried for address parity
        address simulatedDaimoP256Verifier = instantiateDaimoP256Verifier();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedDaimoP256Verifier,
                DAIMO_P256_VERIFIER,
                PREDEPLOY_NONCE,
                sharedBalance,
                "daimo p256 verifier"
            )
        );
        address simulatedFCLP256Verifier = instantiateFCLP256Verifier();
        assertFalse(
            yamlAppendGenesisAccount(
                dest, simulatedFCLP256Verifier, FCL_P256_VERIFIER, PREDEPLOY_NONCE, sharedBalance, "fcl p256 verifier"
            )
        );

        // safe webauthn shared signer (no storage of its own) — delegatecall-only variant
        // that keeps a Safe's passkey in the Safe's storage. Bakes `address(this)`, so it
        // is valid only at its canonical address
        address simulatedWebAuthnSharedSigner = instantiateSafeWebAuthnSharedSigner();
        assertFalse(
            yamlAppendGenesisAccount(
                dest,
                simulatedWebAuthnSharedSigner,
                SAFE_WEBAUTHN_SHARED_SIGNER,
                PREDEPLOY_NONCE,
                sharedBalance,
                "safe webauthn shared signer"
            )
        );

        // safe v1.3.0 suite. The v1.3.0 proxy factory, unlike v1.4.1's, does not require its
        // singleton to have code, and anyone can put that factory at its canonical address
        // through the Arachnid proxy (or its eip155 twin through the Safe Singleton Factory).
        // A proxy created against an empty singleton is left unowned for whoever calls `setup`
        // first once the singleton exists. With all four singletons in genesis that window
        // never opens. The singletons carry their constructors' `threshold = 1`
        instantiateSafeV130Suite();
        _yamlAppendCanonical(SAFE_V130_SINGLETON, PREDEPLOY_NONCE, "safe v1.3.0 impl", true);
        _yamlAppendCanonical(SAFE_V130_L2_SINGLETON, PREDEPLOY_NONCE, "safe v1.3.0 l2 impl", true);
        _yamlAppendCanonical(SAFE_V130_EIP155_SINGLETON, PREDEPLOY_NONCE, "safe v1.3.0 impl (eip155 address)", true);
        _yamlAppendCanonical(
            SAFE_V130_EIP155_L2_SINGLETON, PREDEPLOY_NONCE, "safe v1.3.0 l2 impl (eip155 address)", true
        );
        _yamlAppendCanonical(SAFE_V130_PROXY_FACTORY, PREDEPLOY_NONCE, "safe v1.3.0 proxy factory", false);
        _yamlAppendCanonical(
            SAFE_V130_FALLBACK_HANDLER, PREDEPLOY_NONCE, "safe v1.3.0 compatibility fallback handler", false
        );
        _yamlAppendCanonical(SAFE_V130_MULTI_SEND, PREDEPLOY_NONCE, "safe v1.3.0 multisend", false);
        _yamlAppendCanonical(
            SAFE_V130_EIP155_MULTI_SEND, PREDEPLOY_NONCE, "safe v1.3.0 multisend (eip155 address)", false
        );
        _yamlAppendCanonical(SAFE_V130_MULTI_SEND_CALL_ONLY, PREDEPLOY_NONCE, "safe v1.3.0 multisend call only", false);
        _yamlAppendCanonical(
            SAFE_V130_EIP155_MULTI_SEND_CALL_ONLY,
            PREDEPLOY_NONCE,
            "safe v1.3.0 multisend call only (eip155 address)",
            false
        );
        _yamlAppendCanonical(SAFE_V130_SIGN_MESSAGE_LIB, PREDEPLOY_NONCE, "safe v1.3.0 sign message lib", false);
        _yamlAppendCanonical(SAFE_V130_CREATE_CALL, PREDEPLOY_NONCE, "safe v1.3.0 create call", false);
        _yamlAppendCanonical(
            SAFE_V130_SIMULATE_TX_ACCESSOR, PREDEPLOY_NONCE, "safe v1.3.0 simulate tx accessor", false
        );

        // safe v1.5.0 suite, the latest Safe release. Other chains deployed it through the Safe
        // Singleton Factory with salt 0, which genesis also carries, so anyone could deploy it
        // later; etching it lets v1.5.0 Safes exist from block 0. Like v1.4.1's, the v1.5.0 proxy
        // factory refuses a singleton without code. The singletons carry their constructors'
        // `threshold = 1`
        instantiateSafeV150Suite();
        _yamlAppendCanonical(SAFE_V150_SINGLETON, PREDEPLOY_NONCE, "safe v1.5.0 impl", true);
        _yamlAppendCanonical(SAFE_V150_L2_SINGLETON, PREDEPLOY_NONCE, "safe v1.5.0 l2 impl", true);
        _yamlAppendCanonical(SAFE_V150_PROXY_FACTORY, PREDEPLOY_NONCE, "safe v1.5.0 proxy factory", false);
        _yamlAppendCanonical(
            SAFE_V150_FALLBACK_HANDLER, PREDEPLOY_NONCE, "safe v1.5.0 compatibility fallback handler", false
        );
        _yamlAppendCanonical(
            SAFE_V150_TOKEN_CALLBACK_HANDLER, PREDEPLOY_NONCE, "safe v1.5.0 token callback handler", false
        );
        _yamlAppendCanonical(
            SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER, PREDEPLOY_NONCE, "safe v1.5.0 extensible fallback handler", false
        );
        _yamlAppendCanonical(SAFE_V150_TO_L2_SETUP, PREDEPLOY_NONCE, "safe v1.5.0 to l2 setup", false);
        _yamlAppendCanonical(SAFE_V150_MULTI_SEND, PREDEPLOY_NONCE, "safe v1.5.0 multisend", false);
        _yamlAppendCanonical(SAFE_V150_MULTI_SEND_CALL_ONLY, PREDEPLOY_NONCE, "safe v1.5.0 multisend call only", false);
        _yamlAppendCanonical(SAFE_V150_SIGN_MESSAGE_LIB, PREDEPLOY_NONCE, "safe v1.5.0 sign message lib", false);
        _yamlAppendCanonical(SAFE_V150_CREATE_CALL, PREDEPLOY_NONCE, "safe v1.5.0 create call", false);
        _yamlAppendCanonical(
            SAFE_V150_SIMULATE_TX_ACCESSOR, PREDEPLOY_NONCE, "safe v1.5.0 simulate tx accessor", false
        );
        _yamlAppendCanonical(SAFE_V150_MIGRATION, PREDEPLOY_NONCE, "safe v1.5.0 migration", false);

        // createx (no storage). Its only route to the canonical address after genesis is the
        // author's presigned nonce-0 transaction (100 gwei, a top-up to a third-party EOA), so
        // it is etched instead, and the deployer's nonce 0 is marked spent
        instantiateCreateX();
        _yamlAppendCanonical(CREATEX, PREDEPLOY_NONCE, "createx", false);
        _writeSpentDeployerNonce(CREATEX_DEPLOYER, CREATEX);

        // erc-4337 entrypoints and the sender creators their constructors CREATE. v0.6 and
        // v0.7 carry their reentrancy guard's initial value; v0.8 bakes a chain-1 EIP-712
        // domain separator that it recomputes whenever `block.chainid` differs
        instantiateEntryPoints();
        _yamlAppendCanonical(
            ENTRY_POINT_V06,
            ENTRY_POINT_NONCE,
            "erc-4337 entrypoint v0.6 (nonce 2: its constructor CREATEd the sender creator at nonce 1)",
            true
        );
        _yamlAppendCanonical(SENDER_CREATOR_V06, PREDEPLOY_NONCE, "erc-4337 sender creator v0.6", false);
        _yamlAppendCanonical(
            ENTRY_POINT_V07,
            ENTRY_POINT_NONCE,
            "erc-4337 entrypoint v0.7 (nonce 2: its constructor CREATEd the sender creator at nonce 1)",
            true
        );
        _yamlAppendCanonical(SENDER_CREATOR_V07, PREDEPLOY_NONCE, "erc-4337 sender creator v0.7", false);
        _yamlAppendCanonical(
            ENTRY_POINT_V08,
            ENTRY_POINT_NONCE,
            "erc-4337 entrypoint v0.8 (nonce 2: its constructor CREATEd the sender creator at nonce 1)",
            false
        );
        _yamlAppendCanonical(SENDER_CREATOR_V08, PREDEPLOY_NONCE, "erc-4337 sender creator v0.8", false);

        // permit2 (no storage); like entrypoint v0.8 it recomputes its chain-1 domain separator
        instantiatePermit2();
        _yamlAppendCanonical(PERMIT2, PREDEPLOY_NONCE, "permit2", false);

        // safe 4337 module + safe module setup (no storage), bound to entrypoint v0.7
        instantiateSafe4337Module();
        _yamlAppendCanonical(SAFE_4337_MODULE, PREDEPLOY_NONCE, "safe 4337 module v0.3.0", false);
        _yamlAppendCanonical(SAFE_MODULE_SETUP, PREDEPLOY_NONCE, "safe module setup v0.3.0", false);

        // governance safe (has storage); SafeL2 must already be etched above — its
        // `setup` delegatecalls the singleton, which must have code at this point
        address simulatedSafe = address(instantiateGovernanceSafe());
        assertTrue(
            yamlAppendGenesisAccount(
                dest,
                simulatedSafe,
                address(governanceSafe),
                PREDEPLOY_NONCE,
                governanceInitialBalance,
                "governance safe"
            )
        );

        // safe owners (no code), shared by the governance, validator and reserve safes and funded so
        // they can pay the gas of the safe transactions they submit
        fundSafeOwners();
        for (uint256 i; i < safeOwners.length; ++i) {
            _writeSafeOwner(safeOwners[i], i);
        }

        // validator safes (have storage), one per genesis validator, at their assigned addresses.
        // The v1.5.0 suite must already be etched above: the v1.5.0 factory refuses a singleton
        // without code, and `setup` delegatecalls it
        address[] memory simulatedValidatorSafes = instantiateValidatorSafes();
        for (uint256 i; i < VALIDATOR_SAFE_COUNT; ++i) {
            assertTrue(
                yamlAppendGenesisAccount(
                    dest,
                    simulatedValidatorSafes[i],
                    _validatorSafe(i),
                    PREDEPLOY_NONCE,
                    sharedBalance,
                    string.concat("validator safe ", vm.toString(i))
                )
            );
        }
        _writeValidatorSafeList();

        // reserve safes (have storage), built like the validator safes and prefunded so each can
        // stake one of the next ten validators to join
        address[] memory simulatedReserveSafes = instantiateReserveSafes();
        for (uint256 i; i < RESERVE_SAFE_COUNT; ++i) {
            assertTrue(
                yamlAppendGenesisAccount(
                    dest,
                    simulatedReserveSafes[i],
                    _reserveSafe(i),
                    PREDEPLOY_NONCE,
                    RESERVE_SAFE_BALANCE,
                    string.concat("reserve safe ", vm.toString(i))
                )
            );
        }

        // wrapped TEL (no constructor, no storage; name/symbol/decimals are constants)
        address simulatedWTEL = address(instantiateWTEL());
        assertFalse(
            yamlAppendGenesisAccount(dest, simulatedWTEL, address(wTEL), PREDEPLOY_NONCE, sharedBalance, "wrapped TEL")
        );

        // EIP-2935 and EIP-4788 system contracts
        instantiateEIP2935AndEIP4788();

        // Multicall3 deterministic deployment
        instantiateMulticall3();

        // Arachnid deterministic deployment proxy (CREATE2)
        instantiateArachnidFactory();

        // TEL precompile (native Rust handler at 0x7e1, needs code for EXTCODESIZE check)
        instantiateTelPrecompile();

        vm.stopBroadcast();
    }

    function _setGovernanceSafeConfig() internal {
        safeOwners.push(0x2358CF87e62618663E781CE52EE7a7F777aC4e65); // l
        safeOwners.push(0x389C4bd707FAb237578A9603F55A02554CAa034b); // s
        safeOwners.push(0xDE5346d15Dc5e0D7b3bE7feFF5d96f548c321e88); // g
        safeOwners.push(0xB5DfE3a88c77a885362a9616405EAAbb5e0dB280); // p
        safeOwners.push(0xDCe4Ef7679E8A81EEE8c71917b21EbbCef45B5BA); // c
        safeOwners.push(0xa21B09Ff93A6ffc466F9d2D979fb2268fDaff248); // no
        safeOwners.push(0x5b9e70501a845FA8105B2f8228a0d243A98d97Fc); // ni
        safeThreshold = 3;
    }

    /// @dev Reads the vendored canonical runtime bytecode, asserts its hash, and etches
    /// it at `target`. Self-referential immutables (SafeToL2Setup, MultiSend and
    /// SimulateTxAccessor each bake `address(this)` into their runtime bytes) stay valid
    /// because the bytes were captured from — and are placed at — the same canonical
    /// address. SignMessageLib carries no such immutable.
    function _etchCanonical(string memory name, address target, bytes32 expectedCodehash) internal {
        bytes memory runtimeCode = vm.parseBytes(vm.readFile(string.concat(root, bytecodeDir, name, ".hex")));
        assertEq(keccak256(runtimeCode), expectedCodehash, string.concat(name, ": vendored bytecode hash mismatch"));
        vm.etch(target, runtimeCode);
    }

    /// @dev Etches canonical bytecode and replicates one storage write its constructor made,
    /// registering the slot for yaml emission
    function _etchCanonicalWithSlot(
        string memory name,
        address target,
        bytes32 expectedCodehash,
        bytes32 slot,
        bytes32 value
    )
        internal
    {
        _etchCanonical(name, target, expectedCodehash);
        vm.store(target, slot, value);
        writtenStorageSlots[target].push(slot);
    }

    /// @dev Etches a canonical Safe singleton and replicates its constructor's only
    /// storage effect (`threshold = 1`), registering the slot for yaml emission
    function _etchCanonicalSingleton(string memory name, address target, bytes32 expectedCodehash) internal {
        _etchCanonicalWithSlot(name, target, expectedCodehash, SAFE_THRESHOLD_SLOT, bytes32(uint256(1)));
    }

    /// @dev Appends a canonical contract that was etched in place at its genesis address and
    /// asserts whether it carries storage
    function _yamlAppendCanonical(address target, uint64 nonce, string memory comment, bool expectStorage) internal {
        assertEq(yamlAppendGenesisAccount(dest, target, target, nonce, sharedBalance, comment), expectStorage, comment);
    }

    /// @dev Writes `deployer` at nonce 1, marking spent the nonce-0 transaction that created
    /// `created` on other chains, as for the other deployer EOAs in this file
    function _writeSpentDeployerNonce(address deployer, address created) internal {
        vm.writeLine(
            dest, string.concat('"', vm.toString(deployer), '": # use nonce 0 for creating ', vm.toString(created))
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");
    }

    /// @dev Writes Safe owner `index` as an account without code at nonce 0 holding
    /// `SAFE_OWNER_BALANCE`
    function _writeSafeOwner(address owner, uint256 index) internal {
        vm.writeLine(dest, string.concat('"', vm.toString(owner), '": # safe owner ', vm.toString(index)));
        vm.writeLine(dest, "  nonce: 0");
        vm.writeLine(dest, string.concat("  balance: ", vm.toString(SAFE_OWNER_BALANCE)));
    }

    function instantiateSafeImpl() public returns (Safe) {
        _etchCanonicalSingleton("Safe", SAFE_SINGLETON, SAFE_CODEHASH);
        return Safe(payable(SAFE_SINGLETON));
    }

    function instantiateSafeL2() public returns (address) {
        _etchCanonicalSingleton("SafeL2", SAFE_L2_SINGLETON, SAFE_L2_CODEHASH);
        return SAFE_L2_SINGLETON;
    }

    function instantiateSafeProxyFactory() public returns (SafeProxyFactory) {
        _etchCanonical("SafeProxyFactory", SAFE_PROXY_FACTORY, SAFE_PROXY_FACTORY_CODEHASH);
        return SafeProxyFactory(SAFE_PROXY_FACTORY);
    }

    function instantiateCompatibilityFallbackHandler() public returns (CompatibilityFallbackHandler) {
        _etchCanonical("CompatibilityFallbackHandler", SAFE_FALLBACK_HANDLER, SAFE_FALLBACK_HANDLER_CODEHASH);
        return CompatibilityFallbackHandler(SAFE_FALLBACK_HANDLER);
    }

    function instantiateSafeToL2Setup() public returns (address) {
        _etchCanonical("SafeToL2Setup", SAFE_TO_L2_SETUP, SAFE_TO_L2_SETUP_CODEHASH);
        return SAFE_TO_L2_SETUP;
    }

    function instantiateMultiSend() public returns (address) {
        _etchCanonical("MultiSend", SAFE_MULTI_SEND, SAFE_MULTI_SEND_CODEHASH);
        return SAFE_MULTI_SEND;
    }

    function instantiateMultiSendCallOnly() public returns (address) {
        _etchCanonical("MultiSendCallOnly", SAFE_MULTI_SEND_CALL_ONLY, SAFE_MULTI_SEND_CALL_ONLY_CODEHASH);
        return SAFE_MULTI_SEND_CALL_ONLY;
    }

    function instantiateSignMessageLib() public returns (address) {
        _etchCanonical("SignMessageLib", SAFE_SIGN_MESSAGE_LIB, SAFE_SIGN_MESSAGE_LIB_CODEHASH);
        return SAFE_SIGN_MESSAGE_LIB;
    }

    function instantiateCreateCall() public returns (address) {
        _etchCanonical("CreateCall", SAFE_CREATE_CALL, SAFE_CREATE_CALL_CODEHASH);
        return SAFE_CREATE_CALL;
    }

    function instantiateSimulateTxAccessor() public returns (address) {
        _etchCanonical("SimulateTxAccessor", SAFE_SIMULATE_TX_ACCESSOR, SAFE_SIMULATE_TX_ACCESSOR_CODEHASH);
        return SAFE_SIMULATE_TX_ACCESSOR;
    }

    function instantiateSafeSingletonFactory() public returns (address) {
        _etchCanonical("SafeSingletonFactory", SAFE_SINGLETON_FACTORY, SAFE_SINGLETON_FACTORY_CODEHASH);
        return SAFE_SINGLETON_FACTORY;
    }

    function instantiateSafeMigration() public returns (address) {
        _etchCanonical("SafeMigration", SAFE_MIGRATION, SAFE_MIGRATION_CODEHASH);
        return SAFE_MIGRATION;
    }

    function instantiateSafeToL2Migration() public returns (address) {
        _etchCanonical("SafeToL2Migration", SAFE_TO_L2_MIGRATION, SAFE_TO_L2_MIGRATION_CODEHASH);
        return SAFE_TO_L2_MIGRATION;
    }

    /// @dev Embeds the singleton's address as its `SINGLETON` immutable (and in every
    /// signer proxy it creates), which is why the singleton must sit at its canonical
    /// address. Its yaml nonce is `SAFE_WEBAUTHN_SIGNER_FACTORY_NONCE`
    function instantiateSafeWebAuthnSignerFactory() public returns (address) {
        _etchCanonical("SafeWebAuthnSignerFactory", SAFE_WEBAUTHN_SIGNER_FACTORY, SAFE_WEBAUTHN_SIGNER_FACTORY_CODEHASH);
        return SAFE_WEBAUTHN_SIGNER_FACTORY;
    }

    function instantiateSafeWebAuthnSignerSingleton() public returns (address) {
        _etchCanonical(
            "SafeWebAuthnSignerSingleton", SAFE_WEBAUTHN_SIGNER_SINGLETON, SAFE_WEBAUTHN_SIGNER_SINGLETON_CODEHASH
        );
        return SAFE_WEBAUTHN_SIGNER_SINGLETON;
    }

    function instantiateDaimoP256Verifier() public returns (address) {
        _etchCanonical("DaimoP256Verifier", DAIMO_P256_VERIFIER, DAIMO_P256_VERIFIER_CODEHASH);
        return DAIMO_P256_VERIFIER;
    }

    function instantiateFCLP256Verifier() public returns (address) {
        _etchCanonical("FCLP256Verifier", FCL_P256_VERIFIER, FCL_P256_VERIFIER_CODEHASH);
        return FCL_P256_VERIFIER;
    }

    /// @dev Bakes `address(this)` into its runtime as an immutable compared against
    /// `ADDRESS` (delegatecall-only guard), so like `MultiSend` it is valid only at
    /// the canonical address it was captured from
    function instantiateSafeWebAuthnSharedSigner() public returns (address) {
        _etchCanonical("SafeWebAuthnSharedSigner", SAFE_WEBAUTHN_SHARED_SIGNER, SAFE_WEBAUTHN_SHARED_SIGNER_CODEHASH);
        return SAFE_WEBAUTHN_SHARED_SIGNER;
    }

    /// @dev The full v1.3.0 suite at its canonical (Arachnid-deployed) addresses, plus the eip155
    /// copies of both singletons, MultiSend and MultiSendCallOnly. The singletons have no
    /// immutables, so one file serves both of each singleton's addresses, as it does for
    /// MultiSendCallOnly. MultiSend and SimulateTxAccessor bake `address(this)`
    function instantiateSafeV130Suite() public {
        _etchCanonicalSingleton("safe-v1.3.0/GnosisSafe", SAFE_V130_SINGLETON, SAFE_V130_CODEHASH);
        _etchCanonicalSingleton("safe-v1.3.0/GnosisSafeL2", SAFE_V130_L2_SINGLETON, SAFE_V130_L2_CODEHASH);
        _etchCanonicalSingleton("safe-v1.3.0/GnosisSafe", SAFE_V130_EIP155_SINGLETON, SAFE_V130_CODEHASH);
        _etchCanonicalSingleton("safe-v1.3.0/GnosisSafeL2", SAFE_V130_EIP155_L2_SINGLETON, SAFE_V130_L2_CODEHASH);
        _etchCanonical(
            "safe-v1.3.0/GnosisSafeProxyFactory", SAFE_V130_PROXY_FACTORY, SAFE_V130_PROXY_FACTORY_CODEHASH
        );
        _etchCanonical(
            "safe-v1.3.0/CompatibilityFallbackHandler", SAFE_V130_FALLBACK_HANDLER, SAFE_V130_FALLBACK_HANDLER_CODEHASH
        );
        _etchCanonical("safe-v1.3.0/MultiSend", SAFE_V130_MULTI_SEND, SAFE_V130_MULTI_SEND_CODEHASH);
        _etchCanonical(
            "safe-v1.3.0/MultiSend.eip155", SAFE_V130_EIP155_MULTI_SEND, SAFE_V130_EIP155_MULTI_SEND_CODEHASH
        );
        _etchCanonical(
            "safe-v1.3.0/MultiSendCallOnly", SAFE_V130_MULTI_SEND_CALL_ONLY, SAFE_V130_MULTI_SEND_CALL_ONLY_CODEHASH
        );
        _etchCanonical(
            "safe-v1.3.0/MultiSendCallOnly",
            SAFE_V130_EIP155_MULTI_SEND_CALL_ONLY,
            SAFE_V130_MULTI_SEND_CALL_ONLY_CODEHASH
        );
        _etchCanonical("safe-v1.3.0/SignMessageLib", SAFE_V130_SIGN_MESSAGE_LIB, SAFE_V130_SIGN_MESSAGE_LIB_CODEHASH);
        _etchCanonical("safe-v1.3.0/CreateCall", SAFE_V130_CREATE_CALL, SAFE_V130_CREATE_CALL_CODEHASH);
        _etchCanonical(
            "safe-v1.3.0/SimulateTxAccessor", SAFE_V130_SIMULATE_TX_ACCESSOR, SAFE_V130_SIMULATE_TX_ACCESSOR_CODEHASH
        );
    }

    /// @dev The full v1.5.0 suite (all 13 contracts of its `canonical` registry) at its canonical
    /// addresses. SafeToL2Setup, MultiSend and SimulateTxAccessor bake `address(this)`; SafeMigration
    /// bakes it too, along with the v1.5.0 Safe, SafeL2 and fallback handler addresses. Every proxy
    /// the factory creates carries the runtime in `safe-v1.5.0/SafeProxy.hex`, which is not an
    /// account of its own
    function instantiateSafeV150Suite() public {
        _etchCanonicalSingleton("safe-v1.5.0/Safe", SAFE_V150_SINGLETON, SAFE_V150_CODEHASH);
        _etchCanonicalSingleton("safe-v1.5.0/SafeL2", SAFE_V150_L2_SINGLETON, SAFE_V150_L2_CODEHASH);
        _etchCanonical("safe-v1.5.0/SafeProxyFactory", SAFE_V150_PROXY_FACTORY, SAFE_V150_PROXY_FACTORY_CODEHASH);
        _etchCanonical(
            "safe-v1.5.0/CompatibilityFallbackHandler", SAFE_V150_FALLBACK_HANDLER, SAFE_V150_FALLBACK_HANDLER_CODEHASH
        );
        _etchCanonical(
            "safe-v1.5.0/TokenCallbackHandler",
            SAFE_V150_TOKEN_CALLBACK_HANDLER,
            SAFE_V150_TOKEN_CALLBACK_HANDLER_CODEHASH
        );
        _etchCanonical(
            "safe-v1.5.0/ExtensibleFallbackHandler",
            SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER,
            SAFE_V150_EXTENSIBLE_FALLBACK_HANDLER_CODEHASH
        );
        _etchCanonical("safe-v1.5.0/SafeToL2Setup", SAFE_V150_TO_L2_SETUP, SAFE_V150_TO_L2_SETUP_CODEHASH);
        _etchCanonical("safe-v1.5.0/MultiSend", SAFE_V150_MULTI_SEND, SAFE_V150_MULTI_SEND_CODEHASH);
        _etchCanonical(
            "safe-v1.5.0/MultiSendCallOnly", SAFE_V150_MULTI_SEND_CALL_ONLY, SAFE_V150_MULTI_SEND_CALL_ONLY_CODEHASH
        );
        _etchCanonical("safe-v1.5.0/SignMessageLib", SAFE_V150_SIGN_MESSAGE_LIB, SAFE_V150_SIGN_MESSAGE_LIB_CODEHASH);
        _etchCanonical("safe-v1.5.0/CreateCall", SAFE_V150_CREATE_CALL, SAFE_V150_CREATE_CALL_CODEHASH);
        _etchCanonical(
            "safe-v1.5.0/SimulateTxAccessor", SAFE_V150_SIMULATE_TX_ACCESSOR, SAFE_V150_SIMULATE_TX_ACCESSOR_CODEHASH
        );
        _etchCanonical("safe-v1.5.0/SafeMigration", SAFE_V150_MIGRATION, SAFE_V150_MIGRATION_CODEHASH);
    }

    /// @dev CreateX bakes only `address(this)` (`_SELF`) and its constructor writes no storage
    function instantiateCreateX() public returns (address) {
        _etchCanonical("createx/CreateX", CREATEX, CREATEX_CODEHASH);
        return CREATEX;
    }

    /// @dev EntryPoint v0.6, v0.7 and v0.8 with their SenderCreators. Each EntryPoint bakes its
    /// SenderCreator's address as an immutable; v0.8's SenderCreator bakes the EntryPoint's.
    /// v0.8 also bakes chain id 1 and its chain-1 EIP-712 domain separator, and rebuilds the
    /// separator from `block.chainid` on any other chain
    function instantiateEntryPoints() public {
        bytes32 notEntered = bytes32(uint256(1));
        _etchCanonicalWithSlot(
            "erc4337/EntryPointV06",
            ENTRY_POINT_V06,
            ENTRY_POINT_V06_CODEHASH,
            ENTRY_POINT_REENTRANCY_STATUS_SLOT,
            notEntered
        );
        _etchCanonical("erc4337/SenderCreatorV06", SENDER_CREATOR_V06, SENDER_CREATOR_V06_CODEHASH);
        _etchCanonicalWithSlot(
            "erc4337/EntryPointV07",
            ENTRY_POINT_V07,
            ENTRY_POINT_V07_CODEHASH,
            ENTRY_POINT_REENTRANCY_STATUS_SLOT,
            notEntered
        );
        _etchCanonical("erc4337/SenderCreatorV07", SENDER_CREATOR_V07, SENDER_CREATOR_V07_CODEHASH);
        _etchCanonical("erc4337/EntryPointV08", ENTRY_POINT_V08, ENTRY_POINT_V08_CODEHASH);
        _etchCanonical("erc4337/SenderCreatorV08", SENDER_CREATOR_V08, SENDER_CREATOR_V08_CODEHASH);
    }

    /// @dev Bakes chain id 1 and its chain-1 EIP-712 domain separator; `DOMAIN_SEPARATOR()`
    /// rebuilds the separator from `block.chainid` on any other chain
    function instantiatePermit2() public returns (address) {
        _etchCanonical("permit2/Permit2", PERMIT2, PERMIT2_CODEHASH);
        return PERMIT2;
    }

    /// @dev Safe4337Module bakes `SUPPORTED_ENTRYPOINT` (EntryPoint v0.7, a predeploy above) and
    /// computes its domain separator from `block.chainid` on every call; SafeModuleSetup bakes
    /// nothing
    function instantiateSafe4337Module() public {
        _etchCanonical("safe-4337-v0.3.0/Safe4337Module", SAFE_4337_MODULE, SAFE_4337_MODULE_CODEHASH);
        _etchCanonical("safe-4337-v0.3.0/SafeModuleSetup", SAFE_MODULE_SETUP, SAFE_MODULE_SETUP_CODEHASH);
    }

    function instantiateWTEL() public returns (WTEL simulatedDeployment) {
        simulatedDeployment = new WTEL();
        copyContractState(address(simulatedDeployment), address(wTEL), new bytes32[](0));
    }

    /// @dev The governance Safe is built on the `SafeL2` singleton, not the L1 `Safe`.
    /// Every counterfactual Safe created on TN lands on SafeL2 anyway (`SafeToL2Setup`
    /// switches the singleton whenever `block.chainid != 1`), and SafeL2's
    /// `SafeMultiSigTransaction`/`SafeModuleTransaction` events are what the Safe
    /// Transaction Service indexes — governance must not be the one Safe on the
    /// network that tooling cannot index. `deployments.SafeImpl` stays the L1
    /// singleton: it is still a predeploy and still the factory-default implementation.
    /// The governance Safe is given `governanceInitialBalance`, the balance its yaml entry carries.
    function instantiateGovernanceSafe() public returns (Safe simulatedDeployment) {
        vm.startStateDiffRecording();

        bytes memory setupData = _safeSetupData(address(compatibilityFallbackHandler));
        simulatedDeployment =
            Safe(payable(address(safeProxyFactory.createProxyWithNonce(SAFE_L2_SINGLETON, setupData, 0x0))));

        Vm.AccountAccess[] memory safeRecords = vm.stopAndReturnStateDiff();
        bytes32[] memory slots = saveWrittenSlots(address(simulatedDeployment), safeRecords);
        copyContractState(address(simulatedDeployment), address(governanceSafe), slots);
        vm.deal(address(governanceSafe), governanceInitialBalance);
    }

    /// @dev `Safe.setup` calldata for every Safe genesis carries: the governance owners and threshold
    /// from `_setGovernanceSafeConfig`, no setup delegatecall, `fallbackHandler`, and no deployment
    /// payment. The `setup` ABI is the same in Safe v1.4.1 and v1.5.0
    function _safeSetupData(address fallbackHandler) internal view returns (bytes memory) {
        address to;
        bytes memory data;
        address paymentToken;
        uint256 payment;
        address paymentReceiver;
        return abi.encodeWithSelector(
            Safe.setup.selector,
            safeOwners,
            safeThreshold,
            to,
            data,
            fallbackHandler,
            paymentToken,
            payment,
            paymentReceiver
        );
    }

    /// @dev Builds the ten validator Safes the genesis validators are staked under, with salt nonces
    /// 0 to 9
    function instantiateValidatorSafes() public returns (address[] memory simulatedDeployments) {
        return _instantiateV150Safes(VALIDATOR_SAFE_BASE, VALIDATOR_SAFE_COUNT, 0);
    }

    /// @dev Builds the ten reserve Safes and gives each `RESERVE_SAFE_BALANCE`. Their setup data is
    /// the validator Safes', so they take the next salt nonces, 10 to 19, or the factory would derive
    /// the validator Safes' simulated addresses again
    function instantiateReserveSafes() public returns (address[] memory simulatedDeployments) {
        simulatedDeployments = _instantiateV150Safes(RESERVE_SAFE_BASE, RESERVE_SAFE_COUNT, VALIDATOR_SAFE_COUNT);
        for (uint256 i; i < RESERVE_SAFE_COUNT; ++i) {
            vm.deal(_reserveSafe(i), RESERVE_SAFE_BALANCE);
        }
    }

    /// @dev Gives each Safe owner `SAFE_OWNER_BALANCE`. The owners are `safeOwners`, which the
    /// governance, validator and reserve Safes share, and there must be `SAFE_OWNER_COUNT` of them, the
    /// count `governanceInitialBalance` is derived with
    function fundSafeOwners() public {
        assertEq(safeOwners.length, SAFE_OWNER_COUNT, "safe owners: count differs from SAFE_OWNER_COUNT");
        for (uint256 i; i < safeOwners.length; ++i) {
            vm.deal(safeOwners[i], SAFE_OWNER_BALANCE);
        }
    }

    /// @dev Builds `count` Safes at the assigned addresses `base + i`. Each is a proxy over the v1.5.0
    /// SafeL2 singleton with the v1.5.0 CompatibilityFallbackHandler, no modules and no guard, and its
    /// owners and threshold are the governance Safe's: `_safeSetupData` reads the same `safeOwners`
    /// and `safeThreshold`. Like the governance Safe, each is created through the real factory (the
    /// canonical v1.5.0 one, salt nonce `saltOffset + i`) and its code and written storage are then
    /// copied to its assigned address. The addresses are assigned rather than derived, so a
    /// correction to the governance owners or threshold before genesis changes the Safes' storage
    /// and never their addresses
    function _instantiateV150Safes(
        address base,
        uint256 count,
        uint256 saltOffset
    )
        internal
        returns (address[] memory simulatedDeployments)
    {
        bytes memory setupData = _safeSetupData(SAFE_V150_FALLBACK_HANDLER);
        simulatedDeployments = new address[](count);
        for (uint256 i; i < count; ++i) {
            vm.startStateDiffRecording();
            // the v1.5.0 factory keeps the v1.4.1 `createProxyWithNonce` ABI
            address simulated = address(
                SafeProxyFactory(SAFE_V150_PROXY_FACTORY)
                    .createProxyWithNonce(SAFE_V150_L2_SINGLETON, setupData, saltOffset + i)
            );
            Vm.AccountAccess[] memory records = vm.stopAndReturnStateDiff();
            bytes32[] memory slots = saveWrittenSlots(simulated, records);

            address target = address(uint160(base) + uint160(i));
            copyContractState(simulated, target, slots);
            _assertV150Safe(target);
            simulatedDeployments[i] = simulated;
        }
    }

    /// @dev The assigned address of validator `index`'s Safe
    function _validatorSafe(uint256 index) internal pure returns (address) {
        require(index < VALIDATOR_SAFE_COUNT, "validator safe index out of range");
        return address(uint160(VALIDATOR_SAFE_BASE) + uint160(index));
    }

    /// @dev The assigned address of reserve Safe `index`
    function _reserveSafe(uint256 index) internal pure returns (address) {
        require(index < RESERVE_SAFE_COUNT, "reserve safe index out of range");
        return address(uint160(RESERVE_SAFE_BASE) + uint160(index));
    }

    /// @dev Asserts a copied validator or reserve Safe carries the governance owners and threshold,
    /// the v1.5.0 SafeL2 singleton and the v1.5.0 CompatibilityFallbackHandler
    function _assertV150Safe(address safe) internal view {
        assertEq(address(uint160(uint256(vm.load(safe, bytes32(0))))), SAFE_V150_L2_SINGLETON, "v1.5.0 safe: singleton");
        assertEq(
            address(uint160(uint256(vm.load(safe, SAFE_FALLBACK_HANDLER_SLOT)))),
            SAFE_V150_FALLBACK_HANDLER,
            "v1.5.0 safe: fallback handler"
        );
        assertEq(Safe(payable(safe)).getOwners(), safeOwners, "v1.5.0 safe: owners");
        assertEq(Safe(payable(safe)).getThreshold(), safeThreshold, "v1.5.0 safe: threshold");
    }

    /// @dev Writes `validator-safes.yaml`: a yaml sequence of the validator Safe addresses,
    /// checksummed and quoted, in validator order
    function _writeValidatorSafeList() internal {
        string memory path = string.concat(root, validatorSafesFileName);
        if (vm.exists(path)) vm.removeFile(path);
        vm.writeLine(path, "# Generated by script/GenerateGenesisPrecompileConfig.s.sol; do not edit by hand.");
        vm.writeLine(path, "# The genesis validator Safes in validator order: entry N is validator N's Safe.");
        for (uint256 i; i < VALIDATOR_SAFE_COUNT; ++i) {
            vm.writeLine(path, string.concat('- "', vm.toString(_validatorSafe(i)), '"'));
        }
    }

    /// @dev Writes the `nonce`/`balance` pair shared by every predeploy whose entry is
    /// hardcoded rather than produced by `yamlAppendGenesisAccount`. Kept on `PREDEPLOY_NONCE`
    /// so the whole file states one convention; the deployer-EOA entries below deliberately
    /// hardcode their own `nonce: 1`, which means "presigned tx spent", not "EIP-161 initial"
    function _writePredeployNonceAndBalance() internal {
        vm.writeLine(dest, string.concat("  nonce: ", vm.toString(uint256(PREDEPLOY_NONCE))));
        vm.writeLine(dest, "  balance: 0");
    }

    /// @dev Writes Multicall3 deterministic deployment configuration directly to the yaml
    function instantiateMulticall3() internal {
        // Multicall3: well-known deterministic deployment
        vm.writeLine(dest, '"0xcA11bde05977b3631167028862bE2a173976CA11": # multicall');
        _writePredeployNonceAndBalance();
        vm.writeLine(
            dest,
            "  code: 0x6080604052600436106100f35760003560e01c80634d2301cc1161008a578063a8b0574e11610059578063a8b0574e1461025a578063bce38bd714610275578063c3077fa914610288578063ee82ac5e1461029b57600080fd5b80634d2301cc146101ec57806372425d9d1461022157806382ad56cb1461023457806386d516e81461024757600080fd5b80633408e470116100c65780633408e47014610191578063399542e9146101a45780633e64a696146101c657806342cbb15c146101d957600080fd5b80630f28c97d146100f8578063174dea711461011a578063252dba421461013a57806327e86d6e1461015b575b600080fd5b34801561010457600080fd5b50425b6040519081526020015b60405180910390f35b61012d610128366004610a85565b6102ba565b6040516101119190610bbe565b61014d610148366004610a85565b6104ef565b604051610111929190610bd8565b34801561016757600080fd5b50437fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0140610107565b34801561019d57600080fd5b5046610107565b6101b76101b2366004610c60565b610690565b60405161011193929190610cba565b3480156101d257600080fd5b5048610107565b3480156101e557600080fd5b5043610107565b3480156101f857600080fd5b50610107610207366004610ce2565b73ffffffffffffffffffffffffffffffffffffffff163190565b34801561022d57600080fd5b5044610107565b61012d610242366004610a85565b6106ab565b34801561025357600080fd5b5045610107565b34801561026657600080fd5b50604051418152602001610111565b61012d610283366004610c60565b61085a565b6101b7610296366004610a85565b610a1a565b3480156102a757600080fd5b506101076102b6366004610d18565b4090565b60606000828067ffffffffffffffff8111156102d8576102d8610d31565b60405190808252806020026020018201604052801561031e57816020015b6040805180820190915260008152606060208201528152602001906001900390816102f65790505b5092503660005b8281101561047757600085828151811061034157610341610d60565b6020026020010151905087878381811061035d5761035d610d60565b905060200281019061036f9190610d8f565b6040810135958601959093506103886020850185610ce2565b73ffffffffffffffffffffffffffffffffffffffff16816103ac6060870187610dcd565b6040516103ba929190610e32565b60006040518083038185875af1925050503d80600081146103f7576040519150601f19603f3d011682016040523d82523d6000602084013e6103fc565b606091505b50602080850191909152901515808452908501351761046d577f08c379a000000000000000000000000000000000000000000000000000000000600052602060045260176024527f4d756c746963616c6c333a2063616c6c206661696c656400000000000000000060445260846000fd5b5050600101610325565b508234146104e6576040517f08c379a000000000000000000000000000000000000000000000000000000000815260206004820152601a60248201527f4d756c746963616c6c333a2076616c7565206d69736d6174636800000000000060448201526064015b60405180910390fd5b50505092915050565b436060828067ffffffffffffffff81111561050c5761050c610d31565b60405190808252806020026020018201604052801561053f57816020015b606081526020019060019003908161052a5790505b5091503660005b8281101561068657600087878381811061056257610562610d60565b90506020028101906105749190610e42565b92506105836020840184610ce2565b73ffffffffffffffffffffffffffffffffffffffff166105a66020850185610dcd565b6040516105b4929190610e32565b6000604051808303816000865af19150503d80600081146105f1576040519150601f19603f3d011682016040523d82523d6000602084013e6105f6565b606091505b5086848151811061060957610609610d60565b602090810291909101015290508061067d576040517f08c379a000000000000000000000000000000000000000000000000000000000815260206004820152601760248201527f4d756c746963616c6c333a2063616c6c206661696c656400000000000000000060448201526064016104dd565b50600101610546565b5050509250929050565b43804060606106a086868661085a565b905093509350939050565b6060818067ffffffffffffffff8111156106c7576106c7610d31565b60405190808252806020026020018201604052801561070d57816020015b6040805180820190915260008152606060208201528152602001906001900390816106e55790505b5091503660005b828110156104e657600084828151811061073057610730610d60565b6020026020010151905086868381811061074c5761074c610d60565b905060200281019061075e9190610e76565b925061076d6020840184610ce2565b73ffffffffffffffffffffffffffffffffffffffff166107906040850185610dcd565b60405161079e929190610e32565b6000604051808303816000865af19150503d80600081146107db576040519150601f19603f3d011682016040523d82523d6000602084013e6107e0565b606091505b506020808401919091529015158083529084013517610851577f08c379a000000000000000000000000000000000000000000000000000000000600052602060045260176024527f4d756c746963616c6c333a2063616c6c206661696c656400000000000000000060445260646000fd5b50600101610714565b6060818067ffffffffffffffff81111561087657610876610d31565b6040519080825280602002602001820160405280156108bc57816020015b6040805180820190915260008152606060208201528152602001906001900390816108945790505b5091503660005b82811015610a105760008482815181106108df576108df610d60565b602002602001015190508686838181106108fb576108fb610d60565b905060200281019061090d9190610e42565b925061091c6020840184610ce2565b73ffffffffffffffffffffffffffffffffffffffff1661093f6020850185610dcd565b60405161094d929190610e32565b6000604051808303816000865af19150503d806000811461098a576040519150601f19603f3d011682016040523d82523d6000602084013e61098f565b606091505b506020830152151581528715610a07578051610a07576040517f08c379a000000000000000000000000000000000000000000000000000000000815260206004820152601760248201527f4d756c746963616c6c333a2063616c6c206661696c656400000000000000000060448201526064016104dd565b506001016108c3565b5050509392505050565b6000806060610a2b60018686610690565b919790965090945092505050565b60008083601f840112610a4b57600080fd5b50813567ffffffffffffffff811115610a6357600080fd5b6020830191508360208260051b8501011115610a7e57600080fd5b9250929050565b60008060208385031215610a9857600080fd5b823567ffffffffffffffff811115610aaf57600080fd5b610abb85828601610a39565b90969095509350505050565b6000815180845260005b81811015610aed57602081850181015186830182015201610ad1565b81811115610aff576000602083870101525b50601f017fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe0169290920160200192915050565b600082825180855260208086019550808260051b84010181860160005b84811015610bb1578583037fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe001895281518051151584528401516040858501819052610b9d81860183610ac7565b9a86019a9450505090830190600101610b4f565b5090979650505050505050565b602081526000610bd16020830184610b32565b9392505050565b600060408201848352602060408185015281855180845260608601915060608160051b870101935082870160005b82811015610c52577fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa0888703018452610c40868351610ac7565b95509284019290840190600101610c06565b509398975050505050505050565b600080600060408486031215610c7557600080fd5b83358015158114610c8557600080fd5b9250602084013567ffffffffffffffff811115610ca157600080fd5b610cad86828701610a39565b9497909650939450505050565b838152826020820152606060408201526000610cd96060830184610b32565b95945050505050565b600060208284031215610cf457600080fd5b813573ffffffffffffffffffffffffffffffffffffffff81168114610bd157600080fd5b600060208284031215610d2a57600080fd5b5035919050565b7f4e487b7100000000000000000000000000000000000000000000000000000000600052604160045260246000fd5b7f4e487b7100000000000000000000000000000000000000000000000000000000600052603260045260246000fd5b600082357fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff81833603018112610dc357600080fd5b9190910192915050565b60008083357fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1843603018112610e0257600080fd5b83018035915067ffffffffffffffff821115610e1d57600080fd5b602001915036819003821315610a7e57600080fd5b8183823760009101908152919050565b600082357fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc1833603018112610dc357600080fd5b600082357fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa1833603018112610dc357600080fdfea2646970667358221220bb2b5c71a328032f97c676ae39a1ec2148d3e5d6f73d95e9b17910152d61f16264736f6c634300080c0033"
        );

        // Multicall3 Creator Nonce
        vm.writeLine(
            dest,
            '"0x05f32B3cC3888453ff71B01135B34FF8e41263F2": # use nonce 0 for creating 0xcA11bde05977b3631167028862bE2a173976CA11'
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");
    }

    /// @dev Writes Arachnid deterministic deployment proxy (CREATE2 factory) configuration to yaml
    function instantiateArachnidFactory() internal {
        // CREATE2 Factory
        vm.writeLine(
            dest, '"0x4e59b44847b379578588920cA78FbF26c0B4956C": # arachnid deterministic deployment proxy (CREATE2)'
        );
        _writePredeployNonceAndBalance();
        vm.writeLine(
            dest,
            "  code: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );

        // Keyless deployer nonce
        vm.writeLine(
            dest,
            '"0x3fAB184622Dc19b6109349B94811493BF2a45362": # use nonce 0 for creating 0x4e59b44847b379578588920cA78FbF26c0B4956C'
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");
    }

    /// @dev Writes the TEL precompile genesis account: one byte of code so EXTCODESIZE returns non-zero,
    /// and the total supply. The node's TEL precompile keeps its total supply in slot 100
    /// (`TOTAL_SUPPLY_SLOT`, here `TEL_TOTAL_SUPPLY_SLOT`), in wei, so genesis writes `TEL_TOTAL_SUPPLY`
    /// there, in the storage format `yamlAppendGenesisAccount` writes
    function instantiateTelPrecompile() internal {
        vm.writeLine(dest, '"0x00000000000000000000000000000000000007e1": # TEL precompile');
        vm.writeLine(dest, "  nonce: 0");
        vm.writeLine(dest, "  balance: 0");
        vm.writeLine(dest, '  code: "0xfe"'); // use "" otherwise yaml deserializes a number
        vm.writeLine(dest, "  storage:");
        vm.writeLine(
            dest,
            string.concat(
                '    "', vm.toString(TEL_TOTAL_SUPPLY_SLOT), '": "', vm.toString(bytes32(TEL_TOTAL_SUPPLY)), '"'
            )
        );
    }

    /// @dev Writes EIP-2935 and EIP-4788 system contracts configuration directly to the yaml
    function instantiateEIP2935AndEIP4788() internal {
        // EIP-2935: Historic Block Hashes
        vm.writeLine(dest, '"0x0000F90827F1C53a10cb7A02335B175320002935": # historic block hashes');
        _writePredeployNonceAndBalance();
        vm.writeLine(
            dest,
            "  code: 0x3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500"
        );

        // EIP-4788: Beacon Block Roots
        vm.writeLine(dest, '"0x000f3df6d732807ef1319fb7b8bb8522d0beac02": # consensus block roots');
        _writePredeployNonceAndBalance();
        vm.writeLine(
            dest,
            "  code: 0x3373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500"
        );

        // Factory/Creator Nonces
        vm.writeLine(
            dest,
            '"0x0B799C86a49DEeb90402691F1041aa3AF2d3C875": # use nonce 0 for creating 0x000f3df6d732807ef1319fb7b8bb8522d0beac02'
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");

        vm.writeLine(
            dest,
            '"0x3462413Af4609098e1E27A490f554f260213D685": # use nonce 0 for creating 0x0000F90827F1C53a10cb7A02335B175320002935'
        );
        vm.writeLine(dest, "  nonce: 1");
        vm.writeLine(dest, "  balance: 0");
    }
}

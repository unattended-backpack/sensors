// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

import { Script, console } from "forge-std/Script.sol";

import { Registry } from "src/Registry.sol";
import { EpochState } from "src/EpochState.sol";
import { ISystemVerifier } from "src/ISystemVerifier.sol";
import { SP1Verifier } from "src/verifier/vendor/sp1/v5.0.0/SP1VerifierPlonk.sol";
import { R0Verifier } from "src/verifier/R0Verifier.sol";
import { ControlID } from "src/verifier/vendor/risc0/groth16/ControlID.sol";

/// Deploys the loranet contract set — Registry, the two real zkVM verifiers
/// (SP1 PLONK + RISC Zero Groth16), and the `EpochState` quorum — to a
/// configurable L1. Sovereign: the verifiers are the vendored, immutable,
/// admin-free base contracts (no gateway/router killswitch).
///
/// Usage (driven by the Makefile `deploy` target):
///   SP1_VKEY=0x.. R0_IMAGE_ID=0x.. PROVER_QUORUM=2 \
///   forge script script/Deploy.s.sol \
///     --rpc-url $L1_RPC --private-key $ADMIN_PRIVATE_KEY --broadcast --slow
///
/// Env:
///   SP1_VKEY        bytes32  SP1 program commitment (verification key). Required.
///   R0_IMAGE_ID     bytes32  RISC Zero image id (program commitment). Required.
///   PROVER_QUORUM   uint8    Distinct systems required to finalize (default 2).
///   SP1_VERIFIER    address  Reuse an existing SP1 verifier instead of deploying.
///   R0_VERIFIER     address  Reuse an existing R0 verifier instead of deploying.
///   REGISTRY_ROOT   bytes32  Initial sensor-enrollment root (default 0).
///   FUNDER_SET_HASH bytes32  Initial funder-set hash (default 0).
///
/// System order is fixed: index 0 = SP1, index 1 = RISC Zero. The `key: value`
/// lines below are parsed by the Makefile.
contract Deploy is Script {
    function run() external {
        bytes32 sp1Vkey = vm.envBytes32("SP1_VKEY");
        bytes32 r0ImageId = vm.envBytes32("R0_IMAGE_ID");
        uint8 quorum = uint8(vm.envOr("PROVER_QUORUM", uint256(2)));
        address sp1Override = vm.envOr("SP1_VERIFIER", address(0));
        address r0Override = vm.envOr("R0_VERIFIER", address(0));
        bytes32 registryRoot = vm.envOr("REGISTRY_ROOT", bytes32(0));
        bytes32 funderSetHash = vm.envOr("FUNDER_SET_HASH", bytes32(0));

        vm.startBroadcast();

        // SP1 PLONK verifier — already exposes the `ISystemVerifier` shape.
        address sp1 = sp1Override == address(0) ? address(new SP1Verifier()) : sp1Override;

        // RISC Zero Groth16 verifier (+ ISystemVerifier adapter), pinned to the
        // zkVM 3.0 circuit control id.
        address r0 = r0Override == address(0)
            ? address(new R0Verifier(ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID))
            : r0Override;

        Registry registry = new Registry(registryRoot, funderSetHash);

        ISystemVerifier[] memory verifiers = new ISystemVerifier[](2);
        verifiers[0] = ISystemVerifier(sp1);
        verifiers[1] = ISystemVerifier(r0);
        bytes32[] memory commitments = new bytes32[](2);
        commitments[0] = sp1Vkey;
        commitments[1] = r0ImageId;

        EpochState epochState = new EpochState(registry, verifiers, commitments, quorum);
        vm.stopBroadcast();

        console.log("");
        console.log("=== Deployed loranet Contracts ===");
        console.log("sp1_verifier:", sp1);
        console.log("risc0_verifier:", r0);
        console.log("registry:", address(registry));
        console.log("epoch_state:", address(epochState));
        console.log("prover_quorum:", quorum);
        console.log("chain_id:", block.chainid);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import { Test } from "forge-std/Test.sol";
import {
    SP1Verifier as SP1VerifierPlonk
} from "src/verifier/vendor/sp1/v5.0.0/SP1VerifierPlonk.sol";
import {
    RiscZeroGroth16Verifier
} from "src/verifier/vendor/risc0/groth16/RiscZeroGroth16Verifier.sol";
import { ControlID } from "src/verifier/vendor/risc0/groth16/ControlID.sol";

/// Pins the vendored verifier versions to loranet's prover stack (sp1-sdk
/// 5.2.4 / circuit v5.0.0, risc0-zkvm 3.0.x). If a vendored bump silently
/// changes the SP1 verifier hash or the RISC Zero control root, these anchors
/// fail. See `src/verifier/vendor/README.md` for how the constants are derived.
contract VendoredVerifiersTest is Test {
    /// The SP1 PLONK proof selector is the first 4 bytes of the verifier hash;
    /// the full hash for circuit v5.0.0 (sp1-sdk 5.2.4) is pinned here. loranet
    /// runs SP1 in PLONK mode.
    function test_sp1PlonkVerifierHash_matchesSdk524() public {
        SP1VerifierPlonk sp1 = new SP1VerifierPlonk();
        assertEq(sp1.VERSION(), "v5.0.0");
        assertEq(
            sp1.VERIFIER_HASH(),
            0xd4e8ecd2357dd882209800acd6abb443d231cf287d77ba62b732ce937c8b56e7
        );
    }

    /// The RISC Zero control root + BN254 control id for the zkVM 3.0 circuit,
    /// and the verifier self-reports version 3.0.0.
    function test_risc0ControlRoot_matchesZkvm30() public {
        assertEq(
            ControlID.CONTROL_ROOT,
            hex"a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56"
        );
        assertEq(
            ControlID.BN254_CONTROL_ID,
            hex"04446e66d300eb7fb45c9726bb53c793dda407a62e9601618bb43c5c14657ac0"
        );
        RiscZeroGroth16Verifier r0 = new RiscZeroGroth16Verifier(
            ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID
        );
        assertEq(r0.VERSION(), "3.0.0");
        assertEq(r0.BN254_CONTROL_ID(), ControlID.BN254_CONTROL_ID);
    }
}

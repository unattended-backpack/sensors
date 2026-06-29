// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import { Test } from "forge-std/Test.sol";
import { R0Verifier } from "src/verifier/R0Verifier.sol";
import { ControlID } from "src/verifier/vendor/risc0/groth16/ControlID.sol";
import {
    SP1Verifier as SP1VerifierPlonk
} from "src/verifier/vendor/sp1/v5.0.0/SP1VerifierPlonk.sol";

/// End-to-end correctness: feed the *real* proofs produced by loranet's provers
/// to the vendored verifiers and assert they accept — the strongest confirmation
/// that the deployed verifier matches our prover stack (stronger than the
/// version-pin anchors in `VendoredVerifiers.t.sol`).
///
/// Fixtures are generated from the proof bundles by `make proof-fixtures`
/// (`test/fixtures/{r0,sp1}_proof.json`, hex fields). They exist only after the
/// corresponding proof has been produced; the tests skip cleanly if absent so
/// `forge test` stays green on a fresh clone.
contract ProofVerificationTest is Test {
    function _exists(string memory path) internal view returns (bool) {
        try vm.readFile(path) returns (string memory) {
            return true;
        } catch {
            return false;
        }
    }

    /// The real RISC Zero Groth16 receipt verifies against the vendored
    /// `RiscZeroGroth16Verifier` (via the `R0Verifier` adapter): selector-prefix
    /// the raw seal, pass the journal as public values, expect no revert.
    function test_r0_realProof_verifies() public {
        string memory path = "test/fixtures/r0_proof.json";
        if (!_exists(path)) {
            emit log("skip: test/fixtures/r0_proof.json absent (run `make proof-fixtures`)");
            return;
        }
        string memory json = vm.readFile(path);
        bytes32 imageId = vm.parseJsonBytes32(json, ".imageId");
        bytes memory journal = vm.parseJsonBytes(json, ".journal");
        bytes memory rawSeal = vm.parseJsonBytes(json, ".seal");

        R0Verifier r0 = new R0Verifier(ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID);
        // The bundle stores the raw Groth16 seal; on-chain wants the verifier
        // selector prefixed (risc0-ethereum encode_seal). publicValues = journal,
        // so the adapter's sha256(publicValues) is the journal digest.
        bytes memory seal = abi.encodePacked(r0.SELECTOR(), rawSeal);
        r0.verifyProof(imageId, journal, seal); // reverts if the proof is invalid

        // A tampered journal must be rejected (flip one byte → different digest).
        bytes memory badJournal = journal;
        badJournal[0] = badJournal[0] ^ bytes1(uint8(1));
        vm.expectRevert();
        r0.verifyProof(imageId, badJournal, seal);
    }

    /// The real SP1 PLONK proof verifies against the vendored `SP1VerifierPlonk`.
    /// Its `verifyProof(vkey, publicValues, proofBytes)` is already the
    /// `ISystemVerifier` shape and the proof is already selector-prefixed, so it
    /// is fed verbatim; a tampered vkey must be rejected.
    function test_sp1_realProof_verifies() public {
        string memory path = "test/fixtures/sp1_proof.json";
        if (!_exists(path)) {
            emit log("skip: test/fixtures/sp1_proof.json absent (run `make proof-fixtures`)");
            return;
        }
        string memory json = vm.readFile(path);
        bytes32 vkey = vm.parseJsonBytes32(json, ".vkey");
        bytes memory publicValues = vm.parseJsonBytes(json, ".publicValues");
        bytes memory proof = vm.parseJsonBytes(json, ".proof");

        SP1VerifierPlonk sp1 = new SP1VerifierPlonk();
        sp1.verifyProof(vkey, publicValues, proof); // reverts if the proof is invalid

        // A wrong program vkey must be rejected.
        vm.expectRevert();
        sp1.verifyProof(bytes32(uint256(vkey) ^ 1), publicValues, proof);
    }
}

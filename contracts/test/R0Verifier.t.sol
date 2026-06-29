// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import { Test } from "forge-std/Test.sol";
import { R0Verifier } from "src/verifier/R0Verifier.sol";
import { ControlID } from "src/verifier/vendor/risc0/groth16/ControlID.sol";
import {
    IRiscZeroVerifier
} from "src/verifier/vendor/risc0/IRiscZeroVerifier.sol";

/// `R0Verifier` folds the RISC Zero adapter into the vendored verifier:
/// `verifyProof(commitment, publicValues, proof)` maps onto the inherited
/// `verify(proof, commitment, sha256(publicValues))`.
contract R0VerifierTest is Test {
    R0Verifier internal verifier;

    function setUp() public {
        verifier = new R0Verifier(ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID);
    }

    /// `verifyProof` maps onto `verify()` with `journalDigest = sha256(pv)`,
    /// `commitment` as the imageId, and `proof` as the seal. The inner `verify`
    /// reverts on a bogus seal, but `expectCall` confirms the arguments were
    /// mapped correctly first.
    function test_verifyProof_mapsToJournalDigest() public {
        bytes32 commitment = bytes32(uint256(0x1234));
        bytes memory publicValues = hex"00112233445566778899aabbccddeeff";
        bytes memory proof = hex"deadbeef";

        vm.expectCall(
            address(verifier),
            abi.encodeCall(
                IRiscZeroVerifier.verify,
                (proof, commitment, sha256(publicValues))
            )
        );
        vm.expectRevert();
        verifier.verifyProof(commitment, publicValues, proof);
    }
}

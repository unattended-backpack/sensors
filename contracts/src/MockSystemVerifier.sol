// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

import { ISystemVerifier } from "./ISystemVerifier.sol";

/// A placeholder quorum-system verifier for the walking skeleton and tests. It
/// accepts any non-empty proof, which is enough to exercise the quorum wiring
/// while real zkVM proofs are mocked off-chain.
///
/// SOUNDNESS WARNING: verifies nothing. In a real deployment each quorum slot is
/// a deployed SP1 PLONK verifier (conforms to `ISystemVerifier` natively) or a
/// RISC Zero Groth16 verifier behind an adapter, configured by address at deploy
/// time. Do not deploy this where it could be mistaken for real verification.
contract MockSystemVerifier is ISystemVerifier {
    error EmptyProof();

    function verifyProof(bytes32, bytes calldata, bytes calldata proof) external pure {
        if (proof.length == 0) revert EmptyProof();
    }
}

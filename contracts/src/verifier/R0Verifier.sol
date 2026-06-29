// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.25;

import { ISystemVerifier } from "../ISystemVerifier.sol";
import {
    RiscZeroGroth16Verifier
} from "./vendor/risc0/groth16/RiscZeroGroth16Verifier.sol";

/// @title R0Verifier
/// @notice loranet's sovereign RISC Zero leg: the vendored
///         `RiscZeroGroth16Verifier` plus the `ISystemVerifier.verifyProof`
///         shape `EpochState`'s quorum loop calls — one deployment, no separate
///         adapter contract.
/// @dev    RISC Zero's native `verify(seal, imageId, journalDigest)` wants the
///         SHA-256 digest of the journal. The loranet RISC Zero guest commits
///         `abi.encode(PublicOutputs)` as its journal, and `EpochState` passes
///         those same bytes as `publicValues`, so `sha256(publicValues)` is
///         exactly the journal digest. GPL-3.0 because it extends the GPL-3.0
///         `RiscZeroGroth16Verifier`. Mirrors Sacristy's `R0Verifier`.
contract R0Verifier is RiscZeroGroth16Verifier, ISystemVerifier {
    constructor(bytes32 controlRoot, bytes32 bn254ControlId)
        RiscZeroGroth16Verifier(controlRoot, bn254ControlId)
    {}

    /// @inheritdoc ISystemVerifier
    /// @dev Propagates the RISC Zero verifier's revert when the proof is
    ///      invalid — the revert-on-failure contract `EpochState` relies on.
    function verifyProof(
        bytes32 programCommitment,
        bytes calldata publicValues,
        bytes calldata proof
    ) external view {
        this.verify(proof, programCommitment, sha256(publicValues));
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

/// @title ISystemVerifier
/// @notice The uniform shape every quorum system's proof verifier exposes, so
///         `EpochState.submitEpoch` checks each system's proof through one
///         interface regardless of which zkVM produced it. A verifier reverts
///         when the proof is invalid (revert-on-failure).
/// @dev    This signature matches SP1's `verifyProof`, so a deployed SP1 PLONK
///         verifier conforms with no wrapper; RISC Zero conforms via a thin
///         adapter that maps onto `verify(seal, imageId, sha256(publicValues))`
///         (the RISC Zero guest commits `abi.encode(PublicOutputs)` as its
///         journal, and the contract passes those same bytes as `publicValues`).
///         Modeled on Sacristy's `ISystemVerifier`.
interface ISystemVerifier {
    /// @notice Verify that `proof` attests the program identified by
    ///         `programCommitment` produced `publicValues`. Reverts on failure.
    /// @param programCommitment Per-system program commitment (SP1 vkey or
    ///                          RISC Zero image id).
    /// @param publicValues      ABI-encoded public outputs the proof commits to.
    /// @param proof             The system's proof bytes.
    function verifyProof(
        bytes32 programCommitment,
        bytes calldata publicValues,
        bytes calldata proof
    ) external view;
}

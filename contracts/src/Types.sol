// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

/// Public outputs of the aggregation proof — the journal the contract trusts
/// once the proof verifies. Mirrors the Rust `PublicOutputs` field-for-field.
///
/// The aggregate (`summedCommitment`) is *sealed*: stored as opaque bytes, never
/// operated on with curve math (ristretto is not EVM-precompile-friendly). The
/// funder verifies openings off-chain against it.
struct PublicOutputs {
    uint64 epochId;
    bytes32 perSiteRoot;
    bytes32 summedCommitment;
    bytes32 registryRoot;
    bytes32 daHash;
    /// EIP-4844 point-evaluation challenge `z` (Fiat-Shamir over the blob
    /// commitment) and the claimed evaluation `y = P(z)`. The contract checks the
    /// posted blob opens to `y` at `z`, binding the proof's data to the blob.
    bytes32 blobZ;
    bytes32 blobY;
    uint64 count;
}

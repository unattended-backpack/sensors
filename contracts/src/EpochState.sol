// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.25;

import { ISystemVerifier } from "./ISystemVerifier.sol";
import { Registry } from "./Registry.sol";
import { PublicOutputs } from "./Types.sol";

/// Per-epoch state: the rendezvous point where proven aggregates land.
///
/// Finalizing an epoch requires, over the same `PublicOutputs`:
///   1. the registry root to match (enrollment anchor),
///   2. the backing blob to be on L1 (`postBlobs` / `blobPosted`),
///   3. the blob to open to the proof's `(blobZ, blobY)` via the EIP-4844
///      point-evaluation precompile (content binding),
///   4. a **quorum** of distinct zkVM verifiers to accept the journal
///      `abi.encode(PublicOutputs)` (the Sigil model).
///
/// The submitter is untrusted and replaceable — anyone can post a valid proof
/// set. Soundness comes from the quorum + DA checks, not from who calls.
///
/// Data availability is enforced in two decoupled steps: `postBlobs()`
/// (permissionless, blob-carrying — records `blobPosted[vh]` from `BLOBHASH`)
/// and `submitEpoch()` (requires `blobPosted[outputs.daHash]`). So an epoch
/// cannot finalize unless its backing blob is already on L1 and opens to the
/// proven evaluation.
///
/// Minimal by design: one finalized aggregate per epoch. The commutative /
/// idempotent union over `(device_id, counter)`, the grace window, and the
/// late-claim path are later milestones.
contract EpochState {
    Registry public immutable registry;

    /// The quorum verifier set (one per zkVM system) and their per-system
    /// program commitments (SP1 vkey / RISC Zero image id), parallel arrays.
    ISystemVerifier[] public verifiers;
    bytes32[] public programCommitments;
    /// Minimum number of distinct systems that must accept to finalize.
    uint8 public immutable quorum;

    mapping(uint64 => PublicOutputs) private _epochs;
    mapping(uint64 => bool) public finalized;
    uint64 public latestEpoch;
    bool public hasEpoch;

    /// Versioned hashes of blobs observed on L1 via `postBlobs()`.
    mapping(bytes32 => bool) public blobPosted;

    event EpochFinalized(
        uint64 indexed epochId,
        bytes32 summedCommitment,
        bytes32 perSiteRoot,
        bytes32 daHash,
        uint64 count
    );
    event BlobsPosted(address indexed poster, bytes32[] versionedHashes);

    error StaleRegistryRoot(bytes32 submitted, bytes32 current);
    error AlreadyFinalized(uint64 epochId);
    error EpochNotFinalized(uint64 epochId);
    error NoBlobsInTransaction();
    error DaBlobNotPosted(bytes32 daHash);
    error BadKzgInputLength();
    error PointEvaluationFailed();
    error VerifierConfigInvalid();
    error SystemsProofsLengthMismatch();
    error InsufficientProofs(uint256 got, uint256 quorum);
    error InvalidSystemIndex(uint8 system);
    error DuplicateSystem(uint8 system);

    /// EIP-4844 point-evaluation precompile.
    address constant POINT_EVALUATION_PRECOMPILE = address(0x0A);

    /// @param registry_           Enrollment anchor.
    /// @param verifiers_          One `ISystemVerifier` per zkVM system.
    /// @param programCommitments_ Per-system commitment (SP1 vkey / R0 image id).
    /// @param quorum_             Distinct systems required to finalize.
    constructor(
        Registry registry_,
        ISystemVerifier[] memory verifiers_,
        bytes32[] memory programCommitments_,
        uint8 quorum_
    ) {
        if (
            verifiers_.length == 0 || verifiers_.length != programCommitments_.length
                || quorum_ == 0 || quorum_ > verifiers_.length
        ) {
            revert VerifierConfigInvalid();
        }
        registry = registry_;
        verifiers = verifiers_;
        programCommitments = programCommitments_;
        quorum = quorum_;
    }

    /// Register every blob attached to the calling transaction. Permissionless:
    /// `BLOBHASH(i)` is non-zero only for blobs actually present here, so a
    /// recorded hash means that blob's data is on L1.
    function postBlobs() external {
        uint256 count = 0;
        while (blobhash(count) != bytes32(0)) {
            count++;
        }
        if (count == 0) revert NoBlobsInTransaction();

        bytes32[] memory hashes = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            bytes32 vh = blobhash(i);
            hashes[i] = vh;
            blobPosted[vh] = true;
        }
        emit BlobsPosted(msg.sender, hashes);
    }

    /// Submit a proven epoch aggregate. Permissionless. Requires the backing blob
    /// posted + opening to `(blobZ, blobY)` + a quorum of distinct systems
    /// accepting `abi.encode(outputs)`.
    ///
    /// @param commitment The blob's 48-byte KZG commitment.
    /// @param kzgProof   The 48-byte opening proof for `blobY` at `blobZ`.
    /// @param systems    Per-proof system index into `verifiers` (must be distinct).
    /// @param proofs     Per-proof bytes, parallel to `systems`.
    function submitEpoch(
        PublicOutputs calldata outputs,
        bytes calldata commitment,
        bytes calldata kzgProof,
        uint8[] calldata systems,
        bytes[] calldata proofs
    ) external {
        bytes32 currentRoot = registry.root();
        if (outputs.registryRoot != currentRoot) {
            revert StaleRegistryRoot(outputs.registryRoot, currentRoot);
        }
        if (finalized[outputs.epochId]) revert AlreadyFinalized(outputs.epochId);

        // Data availability: the backing blob must already be on L1.
        if (!blobPosted[outputs.daHash]) revert DaBlobNotPosted(outputs.daHash);

        // Content binding: the posted blob must open to (blobZ, blobY).
        _pointEvaluation(outputs.daHash, outputs.blobZ, outputs.blobY, commitment, kzgProof);

        // Quorum: a threshold of distinct systems must accept the journal.
        _verifyQuorum(outputs, systems, proofs);

        _epochs[outputs.epochId] = outputs;
        finalized[outputs.epochId] = true;
        if (!hasEpoch || outputs.epochId > latestEpoch) {
            latestEpoch = outputs.epochId;
            hasEpoch = true;
        }

        emit EpochFinalized(
            outputs.epochId,
            outputs.summedCommitment,
            outputs.perSiteRoot,
            outputs.daHash,
            outputs.count
        );
    }

    /// Require `>= quorum` distinct systems to accept `abi.encode(outputs)`. Each
    /// verifier reverts on a bad proof, so reaching the end means all supplied
    /// proofs passed.
    function _verifyQuorum(
        PublicOutputs calldata outputs,
        uint8[] calldata systems,
        bytes[] calldata proofs
    ) internal view {
        if (systems.length != proofs.length) revert SystemsProofsLengthMismatch();
        if (systems.length < quorum) revert InsufficientProofs(systems.length, quorum);

        bytes memory publicValues = abi.encode(outputs);
        bool[] memory seen = new bool[](verifiers.length);
        uint8 distinct = 0;
        for (uint256 i = 0; i < systems.length; i++) {
            uint8 s = systems[i];
            if (s >= verifiers.length) revert InvalidSystemIndex(s);
            if (seen[s]) revert DuplicateSystem(s);
            seen[s] = true;
            verifiers[s].verifyProof(programCommitments[s], publicValues, proofs[i]);
            distinct++;
        }
        if (distinct < quorum) revert InsufficientProofs(distinct, quorum);
    }

    /// Verify via the EIP-4844 point-evaluation precompile that the blob with
    /// versioned hash `vh` (and KZG `commitment`) opens to `y` at `z`. The
    /// precompile internally checks `vh == versioned_hash(commitment)`.
    function _pointEvaluation(
        bytes32 vh,
        bytes32 z,
        bytes32 y,
        bytes calldata commitment,
        bytes calldata kzgProof
    ) internal view {
        if (commitment.length != 48 || kzgProof.length != 48) revert BadKzgInputLength();
        bytes memory input = abi.encodePacked(vh, z, y, commitment, kzgProof);
        (bool ok, bytes memory out) = POINT_EVALUATION_PRECOMPILE.staticcall(input);
        if (!ok || out.length != 64) revert PointEvaluationFailed();
    }

    function verifierCount() external view returns (uint256) {
        return verifiers.length;
    }

    /// The finalized public outputs for an epoch. Reverts if not finalized.
    function getEpoch(uint64 epochId) external view returns (PublicOutputs memory) {
        if (!finalized[epochId]) revert EpochNotFinalized(epochId);
        return _epochs[epochId];
    }
}

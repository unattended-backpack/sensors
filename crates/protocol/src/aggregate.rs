//! `verify_and_aggregate` — the program the zkVM proves.
//!
//! Given a batch of sensor objects and the public inputs (`epoch_id`,
//! `registry_root`, `da_hash`), this:
//!
//! 1. checks every object is for this epoch,
//! 2. verifies every signature over `(device_id, epoch, counter, C)`,
//! 3. proves every device is enrolled under `registry_root`,
//! 4. deduplicates `(device_id, counter)` (identical dups collapse; conflicting
//!    ones are fatal),
//! 5. sums the commitments — `Σ Cᵢ`, the sealed network aggregate,
//! 6. builds the per-site hash-tree root so any one site can later be opened,
//!
//! and returns the [`PublicOutputs`] the contract stores once the proof verifies.
//!
//! ## The blind-prover bounds gap (read before "fixing" it)
//!
//! Nowhere here do we look at a value `v` — the witness has none, by design. So
//! we **cannot** range-check `v`. Early on we trust the device's root of trust
//! to have bounded `v` before signing. A *compromised* device could therefore
//! commit to a near-curve-order value and wrap the modular sum, inflating the
//! aggregate, and this code would not catch it — only the funder would, at
//! decryption/audit time. The sound version closes this by verifying a range
//! proof per commitment **right here**, before summing. Do not paper over it
//! with an `assert!(v <= MAX)`: there is no `v` to assert on without breaking
//! the blindness that is the entire point.

use crate::commitment::Generators;
use crate::elgamal::{self, Ciphertext};
use crate::equality;
use crate::error::ProtocolError;
use crate::hashtree;
use crate::registry;
use crate::signing;
use crate::types::SensorObject;
use alloc::vec::Vec;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::Identity,
};
use sha2::{Digest, Sha256};

const SITE_LEAF_TAG: &[u8] = b"loranet/per-site/leaf/v1";

/// Everything the guest needs to aggregate one epoch. Borrows the objects; the
/// three roots/hashes are the public inputs that also reappear in the outputs.
#[derive(Clone, Copy, Debug)]
pub struct AggregationInputs<'a> {
    pub epoch_id: u64,
    pub registry_root: [u8; 32],
    /// KZG commitment to the blob (public input). The on-chain point-evaluation
    /// pins it to the posted blob; the guest derives `da_hash`/`z` from it and
    /// binds over the DA payload it builds from the verified objects.
    pub blob_commitment: [u8; 48],
    /// Funder ElGamal public keys, in funder-set order. Drives the aggregate
    /// channel: each object must carry one ciphertext + equality proof per key.
    /// Empty disables the aggregate channel (used by tests that don't need it).
    pub funder_keys: &'a [RistrettoPoint],
    pub objects: &'a [SensorObject],
}

/// The proof's public outputs — the journal the contract trusts once the proof
/// verifies. All points/roots are 32-byte; the aggregate is
/// *sealed* (opaque without the blinding), yet proven correct and in-batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicOutputs {
    pub epoch_id: u64,
    pub per_site_root: [u8; 32],
    /// `Σ Cᵢ` compressed — a valid Pedersen commitment to `(Σ vᵢ, Σ rᵢ)`.
    pub summed_commitment: [u8; 32],
    pub registry_root: [u8; 32],
    /// Blob versioned hash of the published DA payload.
    pub da_hash: [u8; 32],
    /// EIP-4844 point-evaluation challenge `z` (Fiat-Shamir over the commitment).
    pub blob_z: [u8; 32],
    /// Claimed blob-polynomial evaluation `y = P(z)`. The contract checks the
    /// posted blob opens to `y` at `z` via the point-evaluation precompile,
    /// binding the proof's data to the on-chain blob.
    pub blob_y: [u8; 32],
    /// Number of distinct `(device_id, counter)` readings that contributed.
    pub count: u64,
}

/// The full result of aggregation: the on-chain [`PublicOutputs`] plus the
/// per-funder aggregate ciphertexts. The ciphertexts are not stored on-chain
/// (they go in the published DA payload); their correctness is vouched for by
/// the proof, since this function verified the per-sensor equality proofs before
/// summing.
#[derive(Clone, Debug)]
pub struct AggregationResult {
    pub public_outputs: PublicOutputs,
    /// One summed ElGamal ciphertext per funder key (empty if no aggregate
    /// channel). Funder `j` decrypts `aggregate_ciphertexts[j]` to read `Σv`.
    pub aggregate_ciphertexts: Vec<Ciphertext>,
}

impl PublicOutputs {
    /// Canonical byte encoding for hashing into the journal and for the
    /// native-vs-zkVM identical-output regression test.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + 32 * 6 + 8);
        b.extend_from_slice(&self.epoch_id.to_le_bytes());
        b.extend_from_slice(&self.per_site_root);
        b.extend_from_slice(&self.summed_commitment);
        b.extend_from_slice(&self.registry_root);
        b.extend_from_slice(&self.da_hash);
        b.extend_from_slice(&self.blob_z);
        b.extend_from_slice(&self.blob_y);
        b.extend_from_slice(&self.count.to_le_bytes());
        b
    }

    /// ABI encoding of the journal the zkVM guest commits and the on-chain
    /// verifier + contract consume. Eight left-padded 32-byte words in the exact
    /// field order of the Solidity `PublicOutputs` struct (all fields static), so
    /// this equals Solidity `abi.encode(outputs)`.
    pub fn to_journal(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 * 32);
        push_u64_word(&mut b, self.epoch_id);
        b.extend_from_slice(&self.per_site_root);
        b.extend_from_slice(&self.summed_commitment);
        b.extend_from_slice(&self.registry_root);
        b.extend_from_slice(&self.da_hash);
        b.extend_from_slice(&self.blob_z);
        b.extend_from_slice(&self.blob_y);
        push_u64_word(&mut b, self.count);
        b
    }
}

/// Append `v` as a big-endian, 32-byte left-padded ABI word.
fn push_u64_word(b: &mut Vec<u8>, v: u64) {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&v.to_be_bytes());
    b.extend_from_slice(&word);
}

/// Per-site sealed-entry leaf: `H(tag ‖ device_id ‖ counter ‖ C)`.
fn site_leaf(obj: &SensorObject) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SITE_LEAF_TAG);
    h.update(obj.device_id.to_bytes());
    h.update(obj.counter.to_le_bytes());
    h.update(obj.commitment.as_bytes());
    h.finalize().into()
}

/// Verify and aggregate one epoch's batch. See the module docs for the full
/// contract. Deterministic: the result depends only on the *set* of distinct
/// readings, never on the order they arrived (so multiple exits posting
/// overlapping partial batches converge on-chain).
pub fn verify_and_aggregate(inputs: &AggregationInputs) -> Result<AggregationResult, ProtocolError> {
    if inputs.objects.is_empty() {
        return Err(ProtocolError::EmptyBatch);
    }

    // Canonical order by (device_id, counter) so dedup, summation, and the
    // hash-tree root are all order-independent.
    let mut order: Vec<&SensorObject> = inputs.objects.iter().collect();
    order.sort_by(|a, b| a.dedup_key().cmp(&b.dedup_key()));

    // Collapse identical duplicates; reject conflicting ones. Same key groups
    // are adjacent after the sort.
    let mut unique: Vec<&SensorObject> = Vec::with_capacity(order.len());
    for obj in order {
        if let Some(prev) = unique.last() {
            if prev.dedup_key() == obj.dedup_key() {
                if prev.commitment != obj.commitment {
                    return Err(ProtocolError::ConflictingDuplicate);
                }
                continue; // benign duplicate (e.g. reached two exits)
            }
        }
        unique.push(obj);
    }

    // Verify each distinct reading, sum its commitment, and (if the aggregate
    // channel is active) verify its value-equality proofs and accumulate the
    // ElGamal ciphertexts per funder. (`Generators` is held for the future
    // in-guest range-proof verification step.)
    let _gens = Generators::new();
    let num_funders = inputs.funder_keys.len();
    let mut sum = RistrettoPoint::identity();
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(unique.len());
    // Per-funder running list of ciphertexts to sum at the end.
    let mut agg_per_funder: Vec<Vec<Ciphertext>> = (0..num_funders).map(|_| Vec::new()).collect();
    // Per-funder batch of (commitment, ciphertext, proof) verified together in
    // one multiscalar mul after the loop, instead of one verify per proof.
    type EqItem<'a> = (&'a CompressedRistretto, &'a Ciphertext, &'a equality::EqualityProof);
    let mut eq_batch: Vec<Vec<EqItem>> = (0..num_funders).map(|_| Vec::new()).collect();

    for obj in &unique {
        if obj.epoch != inputs.epoch_id {
            return Err(ProtocolError::EpochMismatch);
        }

        let point = obj
            .commitment
            .decompress()
            .ok_or(ProtocolError::MalformedCommitment)?;

        if !registry::verify_enrollment(
            &inputs.registry_root,
            obj.device_id,
            &obj.pubkey,
            &obj.enrollment,
        ) {
            return Err(ProtocolError::NotEnrolled);
        }

        signing::verify_signature(
            &obj.pubkey,
            obj.device_id,
            obj.epoch,
            obj.counter,
            &obj.commitment,
            &obj.signature,
        )?;

        // Aggregate channel: each contributing ciphertext must be proven to
        // encrypt the same value committed in `obj.commitment`, or the summed
        // aggregate a funder later reads would not match the on-chain aggregate.
        if num_funders > 0 {
            if obj.aggregate_cts.len() != num_funders || obj.equality_proofs.len() != num_funders {
                return Err(ProtocolError::AggregateChannelMismatch);
            }
            for j in 0..num_funders {
                let ct = &obj.aggregate_cts[j];
                eq_batch[j].push((&obj.commitment, ct, &obj.equality_proofs[j]));
                agg_per_funder[j].push(*ct);
            }
        }

        sum += point;
        leaves.push(site_leaf(obj));
    }

    // Aggregate-channel soundness: batch-verify every funder's equality proofs
    // in one multiscalar mul each (the dominant guest cost). All-or-nothing —
    // any invalid proof fails the whole epoch (the native prover pre-filters).
    for (j, key) in inputs.funder_keys.iter().enumerate() {
        if !equality::verify_batch(&eq_batch[j], key) {
            return Err(ProtocolError::AggregateProofInvalid);
        }
    }

    let aggregate_ciphertexts = agg_per_funder
        .iter()
        .map(|cts| elgamal::sum(cts))
        .collect::<Result<Vec<_>, _>>()?;

    // Blob binding: build the canonical DA payload from the *verified* objects
    // (their per-site entries + opaque openings) and the summed aggregate
    // ciphertexts, then derive (da_hash, z, y) over it. There is no unverified
    // payload witness — the blob is bound to exactly the data the proof
    // aggregated. The on-chain point-evaluation ties these to the posted blob.
    let payload = crate::payload::build(inputs.objects, aggregate_ciphertexts.clone());
    let binding = crate::blob::bind(&payload.to_bytes(), &inputs.blob_commitment);

    Ok(AggregationResult {
        public_outputs: PublicOutputs {
            epoch_id: inputs.epoch_id,
            per_site_root: hashtree::root(&leaves),
            summed_commitment: sum.compress().to_bytes(),
            registry_root: inputs.registry_root,
            da_hash: binding.da_hash,
            blob_z: binding.z,
            blob_y: binding.y,
            count: unique.len() as u64,
        },
        aggregate_ciphertexts,
    })
}

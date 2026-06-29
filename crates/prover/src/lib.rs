//! The permissionless, blind prover.
//!
//! The prover collects sensor objects, deduplicates and aggregates them, and
//! produces a proof that the aggregation was done correctly — all without ever
//! seeing a plaintext value or the sum. Anyone can run it; it is replaceable and
//! untrusted, because soundness comes from the proof, not from who produced it.
//!
//! [`MockProver`] runs the aggregation natively (the same `protocol` code a real
//! zkVM guest would run) and emits a placeholder proof. A real zkVM prover
//! implements the same [`Prover`] trait and swaps in with no caller changes; a
//! regression test will later assert both produce identical [`PublicOutputs`].

use protocol::{
    verify_and_aggregate, AggregationInputs, Ciphertext, ProtocolError, PublicOutputs,
    RistrettoPoint, SensorObject,
};
use sha2::{Digest, Sha256};

/// A batch of sensor objects to aggregate for one epoch, with the public inputs
/// that bind it to chain state. The objects are commitments + signatures only —
/// never plaintext values (the prover is blind).
#[derive(Clone, Debug)]
pub struct Batch {
    pub epoch_id: u64,
    pub registry_root: [u8; 32],
    /// KZG commitment to the blob (public input).
    pub blob_commitment: [u8; 48],
    /// Funder ElGamal keys for the aggregate channel (empty to disable it).
    pub funder_keys: Vec<RistrettoPoint>,
    pub objects: Vec<SensorObject>,
}

/// A proof and the public outputs it vouches for, plus the per-funder aggregate
/// ciphertexts (which go in the published DA payload, not on-chain).
#[derive(Clone, Debug)]
pub struct ProofBundle {
    pub public_outputs: PublicOutputs,
    pub proof_bytes: Vec<u8>,
    pub aggregate_ciphertexts: Vec<Ciphertext>,
}

/// Produces a proof (or a mock) over a batch of sensor objects.
pub trait Prover {
    fn prove(&self, batch: &Batch) -> Result<ProofBundle, ProtocolError>;
}

/// Native prover: runs `protocol::verify_and_aggregate` and stamps a placeholder
/// proof. The proof carries no soundness — the `MockVerifier` on-chain accepts
/// any non-empty proof — but the public outputs are computed by the exact code
/// the real guest will run, so everything downstream is real.
#[derive(Default)]
pub struct MockProver;

impl MockProver {
    pub fn new() -> Self {
        Self
    }
}

/// Domain tag for the placeholder proof bytes.
const MOCK_PROOF_TAG: &[u8] = b"loranet/mock-proof/v1";

impl Prover for MockProver {
    fn prove(&self, batch: &Batch) -> Result<ProofBundle, ProtocolError> {
        let inputs = AggregationInputs {
            epoch_id: batch.epoch_id,
            registry_root: batch.registry_root,
            blob_commitment: batch.blob_commitment,
            funder_keys: &batch.funder_keys,
            objects: &batch.objects,
        };
        let result = verify_and_aggregate(&inputs)?;
        let public_outputs = result.public_outputs;

        // A non-empty, output-bound placeholder. Stands in for a real receipt;
        // binding it to the outputs makes the mock at least tamper-evident.
        let mut h = Sha256::new();
        h.update(MOCK_PROOF_TAG);
        h.update(public_outputs.to_bytes());
        let proof_bytes = h.finalize().to_vec();

        Ok(ProofBundle {
            public_outputs,
            proof_bytes,
            aggregate_ciphertexts: result.aggregate_ciphertexts,
        })
    }
}

impl ProofBundle {
    /// A short identifier for the proof (for event logs / display).
    pub fn proof_id(&self) -> String {
        hex::encode(&self.proof_bytes[..8.min(self.proof_bytes.len())])
    }
}

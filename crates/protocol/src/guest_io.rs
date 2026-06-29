//! The single guest program and its witness wire format.
//!
//! [`run`] is the one entrypoint the zkVM executes: parse the witness, verify and
//! aggregate, and return the ABI journal bytes to commit. The SP1 and RISC Zero
//! guest wrappers are thin shims that hook each VM's I/O to this function — there
//! is exactly one copy of the guest logic, shared verbatim across both VMs.
//!
//! The witness ([`GuestInput`]) is serialized with postcard (no_std). The host
//! prover builds it and writes it to the VM's stdin; the guest deserializes it
//! here.

use crate::aggregate::{verify_and_aggregate, AggregationInputs};
use crate::error::ProtocolError;
use crate::types::SensorObject;
use crate::RistrettoPoint;
use alloc::vec::Vec;
use curve25519_dalek::ristretto::CompressedRistretto;
use serde::{Deserialize, Serialize};

/// Everything the guest needs, in a postcard-serializable form. Points that the
/// guest re-derives (funder keys → ristretto) travel as their compressed bytes;
/// the 48-byte blob commitment travels as a `Vec<u8>` to dodge serde's 32-byte
/// array limit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuestInput {
    pub epoch_id: u64,
    pub registry_root: [u8; 32],
    pub blob_commitment: Vec<u8>,
    pub funder_keys: Vec<[u8; 32]>,
    /// Each object carries its own opaque opening blobs; the guest builds the DA
    /// payload from these, so there is no separate (unverified) payload input.
    pub objects: Vec<SensorObject>,
}

impl GuestInput {
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("serialize GuestInput")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Why the guest rejected its input.
#[derive(Debug)]
pub enum GuestError {
    /// The witness did not deserialize, or a field was malformed.
    Decode,
    /// Verification/aggregation failed (a dishonest batch).
    Protocol(ProtocolError),
}

impl From<ProtocolError> for GuestError {
    fn from(e: ProtocolError) -> Self {
        GuestError::Protocol(e)
    }
}

/// The guest program. Deserialize the witness, verify + aggregate, and return the
/// ABI journal to commit. Any `Err` means the batch is unprovable — the guest
/// should panic so no proof is produced.
pub fn run(input_bytes: &[u8]) -> Result<Vec<u8>, GuestError> {
    let gi = GuestInput::from_bytes(input_bytes).map_err(|_| GuestError::Decode)?;

    if gi.blob_commitment.len() != 48 {
        return Err(GuestError::Decode);
    }
    let mut blob_commitment = [0u8; 48];
    blob_commitment.copy_from_slice(&gi.blob_commitment);

    let funder_keys: Vec<RistrettoPoint> = gi
        .funder_keys
        .iter()
        .map(|b| {
            CompressedRistretto(*b)
                .decompress()
                .ok_or(GuestError::Decode)
        })
        .collect::<Result<_, _>>()?;

    let inputs = AggregationInputs {
        epoch_id: gi.epoch_id,
        registry_root: gi.registry_root,
        blob_commitment,
        funder_keys: &funder_keys,
        objects: &gi.objects,
    };

    let result = verify_and_aggregate(&inputs)?;
    Ok(result.public_outputs.to_journal())
}

//! Core wire types shared by every layer (sensor, prover, guest, funder).

use crate::elgamal::Ciphertext;
use crate::equality::EqualityProof;
use crate::hashtree::HashTreeBranch;
use alloc::vec::Vec;
use curve25519_dalek::ristretto::CompressedRistretto;
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;

/// Identifies an enrolled device. A `u64` keeps the demo legible (sensor 0..9);
/// the construction does not care about its width, only that it is canonical and
/// covered by the signature and the registry leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub u64);

impl DeviceId {
    /// Canonical little-endian encoding, as fed into signatures and leaves.
    #[inline]
    pub fn to_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }
}

/// The self-contained object a sensor emits each epoch.
///
/// Note what is **not** here: the plaintext value `v` and blinding `r`. Those
/// travel only inside the encrypted opening to the funders. The prover and the
/// guest operate on this object alone, which is why they stay blind.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SensorObject {
    pub device_id: DeviceId,
    pub epoch: u64,
    /// Per-device monotonic counter; `(device_id, counter)` is the dedup key.
    pub counter: u64,
    /// `C = v·G + r·H`, as a compressed ristretto point.
    pub commitment: CompressedRistretto,
    /// ed25519 signature over `(device_id, epoch, counter, C)`.
    #[serde(with = "BigArray")]
    pub signature: [u8; 64],
    /// The device's ed25519 public key (verified enrolled via `enrollment`).
    pub pubkey: [u8; 32],
    /// Proof that `(device_id, pubkey)` is a leaf under the registry root.
    pub enrollment: HashTreeBranch,
    /// Aggregate channel: one ElGamal ciphertext of the value per funder key,
    /// in funder-set order. Empty if the aggregate channel is not in use.
    pub aggregate_cts: Vec<Ciphertext>,
    /// One value-equality proof per `aggregate_cts` entry, proving the ciphertext
    /// encrypts the same value committed in `commitment`. Parallel to
    /// `aggregate_cts`.
    pub equality_proofs: Vec<EqualityProof>,
    /// Opaque per-funder opening blobs (sealed boxes of `(v, r)`). The guest does
    /// not interpret them (blind prover); it folds them into the canonical DA
    /// payload so the blob binding covers them. The funder decrypts them.
    pub openings: Vec<Vec<u8>>,
}

impl SensorObject {
    /// The dedup / ordering key. Aggregation sorts by this so the result is
    /// independent of the order objects arrived from the mesh.
    #[inline]
    pub fn dedup_key(&self) -> (DeviceId, u64) {
        (self.device_id, self.counter)
    }
}

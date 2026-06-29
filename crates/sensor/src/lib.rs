//! The sensor: the trusted edge of the system.
//!
//! A sensor is the one place a plaintext value `v` exists. Each epoch it:
//!
//! 1. picks a fresh random blinding `r` and commits `C = v·G + r·H`,
//! 2. signs `(device_id, epoch, counter, C)` with its enrolled device key, and
//! 3. encrypts the opening `(v, r)` to each funder.
//!
//! The signed [`SensorObject`] is what travels the mesh to the (untrusted)
//! prover; the [`EncryptedOpening`]s are published to the data-availability layer
//! for the funders. After this point nothing downstream can see, forge, or alter
//! a value — the device's root of trust is the integrity anchor.

pub mod opening;

pub use opening::{
    open, seal, EncryptedOpening, FunderPublicKey, FunderSecret, Opening, OpeningError,
};

use ed25519_dalek::{Signer, SigningKey};
use protocol::elgamal;
use protocol::equality::{self, ProofNonces};
use protocol::hashtree::HashTreeBranch;
use protocol::registry::RegistryEntry;
use protocol::signing::signing_message;
use protocol::{DeviceId, Generators, RistrettoPoint, Scalar, SensorObject};
use rand_core::{CryptoRng, RngCore};

/// A funder's public keys, as a sensor needs them: the x25519 key for the
/// individual `(v, r)` opening (sealed box) and the ElGamal key for the
/// homomorphic aggregate channel. Bundled in funder-set order.
#[derive(Clone, Copy, Debug)]
pub struct FunderPubkeys {
    pub sealed: FunderPublicKey,
    pub aggregate: RistrettoPoint,
}

/// One epoch's output from a sensor: the public signed object plus the encrypted
/// openings (one per funder, in the 1-of-3 scheme).
#[derive(Clone, Debug)]
pub struct Reading {
    pub object: SensorObject,
    pub openings: Vec<EncryptedOpening>,
}

/// A simulated sensor hub with its on-device key.
pub struct Sensor {
    device_id: DeviceId,
    signing_key: SigningKey,
    gens: Generators,
}

impl Sensor {
    /// Generate a fresh device: a new ed25519 keypair bound to `device_id`. In
    /// the real system this happens once, on-device, in an HSM-backed ceremony.
    pub fn generate(device_id: DeviceId, mut rng: impl RngCore + CryptoRng) -> Self {
        Self {
            device_id,
            signing_key: SigningKey::generate(&mut rng),
            gens: Generators::new(),
        }
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn verifying_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// The registry entry to enroll this device. The orchestrator collects these
    /// from all sensors, builds the registry, and hands each sensor back its
    /// enrollment branch for [`Sensor::produce`].
    pub fn registry_entry(&self) -> RegistryEntry {
        RegistryEntry {
            device_id: self.device_id,
            pubkey: self.verifying_key(),
        }
    }

    /// Produce one reading: commit, sign, and seal the opening to every funder.
    ///
    /// `value` is the day's volume; the firmware is assumed to have already
    /// bounded it (the RoT-attested-bounds assumption). The blinding `r` is fresh
    /// and random, so it never leaves except inside the encrypted openings.
    ///
    /// `rng` must be a cryptographic RNG; it is used for the blinding and the
    /// per-ciphertext ephemeral keys.
    pub fn produce(
        &self,
        epoch: u64,
        counter: u64,
        value: u64,
        enrollment: &HashTreeBranch,
        funders: &[FunderPubkeys],
        mut rng: impl RngCore + CryptoRng,
    ) -> Reading {
        let blinding = random_scalar(&mut rng);
        let commitment = self.gens.commit(Scalar::from(value), blinding).compress();

        let message = signing_message(self.device_id, epoch, counter, &commitment);
        let signature = self.signing_key.sign(&message).to_bytes();

        // Individual channel: seal the full opening (v, r) to each funder's
        // x25519 key. `&mut rng` threads the *same* RNG through every seal so
        // each gets a distinct ephemeral key.
        let opening = Opening { value, blinding };
        let openings: Vec<EncryptedOpening> = funders
            .iter()
            .enumerate()
            .map(|(i, funder)| seal(&opening, i as u8, &funder.sealed, &mut rng))
            .collect();

        // Aggregate channel: an exponential-ElGamal ciphertext of the value to
        // each funder's ElGamal key, each with a proof that it encrypts the same
        // value committed above (so the homomorphic sum is trustworthy).
        let mut aggregate_cts = Vec::with_capacity(funders.len());
        let mut equality_proofs = Vec::with_capacity(funders.len());
        for funder in funders {
            let a = random_scalar(&mut rng);
            let ct = elgamal::encrypt(value, &funder.aggregate, a);
            let nonces = ProofNonces {
                k_v: random_scalar(&mut rng),
                k_r: random_scalar(&mut rng),
                k_a: random_scalar(&mut rng),
            };
            let proof = equality::prove(value, blinding, a, &commitment, &ct, &funder.aggregate, nonces)
                .expect("honestly-built points decompress");
            aggregate_cts.push(ct);
            equality_proofs.push(proof);
        }

        let object = SensorObject {
            device_id: self.device_id,
            epoch,
            counter,
            commitment,
            signature,
            pubkey: self.verifying_key(),
            enrollment: enrollment.clone(),
            aggregate_cts,
            equality_proofs,
            // Opaque opening blobs the guest folds into the DA payload (so the
            // blob binding covers them) and the funder later decrypts.
            openings: openings.iter().map(EncryptedOpening::to_bytes).collect(),
        };

        Reading { object, openings }
    }
}

/// Uniform scalar from 64 random bytes (wide reduction avoids modulo bias).
fn random_scalar(mut rng: impl RngCore + CryptoRng) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

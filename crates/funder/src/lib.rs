//! The funder: the only party who can take the seal off.
//!
//! A funder holds an x25519 secret. It fetches the encrypted openings, decrypts
//! the ones addressed to it, and for each recovers `(v, r)`. It checks that
//! `v·G + r·H` equals the commitment that site put on-chain — so a device cannot
//! whisper a different value than it committed — then sums the values and checks
//! the total reopens the sealed aggregate stored on L1.
//!
//! Everyone else sees only the sealed commitment; its number is legible to the
//! funders alone.

use protocol::{elgamal, Ciphertext, CompressedRistretto, Generators, Scalar};
use sensor::{open, EncryptedOpening, FunderPubkeys, FunderSecret, OpeningError};
use rand_core::{CryptoRng, RngCore};
use x25519_dalek::{PublicKey, StaticSecret};

/// One site's public commitment paired with the opening addressed to this funder.
pub struct SealedSite {
    pub device_id: u64,
    pub commitment: CompressedRistretto,
    pub opening: EncryptedOpening,
}

/// What a funder learns after opening: the per-site values and the total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub per_site: Vec<(u64, u64)>, // (device_id, value)
    pub total: u64,
}

/// Why an audit failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// A ciphertext could not be decrypted with this funder's key.
    Decrypt(u64),
    /// A decrypted opening did not reopen the site's on-chain commitment — the
    /// device committed to one value and revealed another.
    CommitmentMismatch(u64),
    /// The site openings summed correctly, but the total did not reopen the
    /// on-chain aggregate (a missing/extra site, or a tampered aggregate).
    AggregateMismatch,
}

/// A funder identity. Holds two secrets: an x25519 key for the individual
/// `(v, r)` opening channel and an ElGamal scalar for the homomorphic aggregate
/// channel. The two channels can therefore carry different access policies
/// (e.g. aggregate readable by one funder, individual by a quorum) — a single
/// funder can always open the aggregate here, while the individual channel is
/// where a threshold scheme later slots in.
pub struct Funder {
    index: u8,
    sealed_secret: FunderSecret,
    aggregate_secret: Scalar,
    gens: Generators,
}

impl Funder {
    /// Construct from existing secrets.
    pub fn new(index: u8, sealed_secret: FunderSecret, aggregate_secret: Scalar) -> Self {
        Self { index, sealed_secret, aggregate_secret, gens: Generators::new() }
    }

    /// Generate a fresh funder identity (both keypairs).
    pub fn generate(index: u8, mut rng: impl RngCore + CryptoRng) -> Self {
        let sealed_secret = StaticSecret::random_from_rng(&mut rng);
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        let aggregate_secret = Scalar::from_bytes_mod_order_wide(&wide);
        Self { index, sealed_secret, aggregate_secret, gens: Generators::new() }
    }

    pub fn index(&self) -> u8 {
        self.index
    }

    /// The public keys a sensor encrypts to (both channels), in this funder's slot.
    pub fn pubkeys(&self) -> FunderPubkeys {
        FunderPubkeys {
            sealed: PublicKey::from(&self.sealed_secret),
            aggregate: elgamal::public_key(&self.aggregate_secret),
        }
    }

    /// Open the aggregate with a single ElGamal decryption — *without* touching
    /// any individual reading. `max` bounds the discrete-log recovery. Returns
    /// the revealed total, or `None` if it doesn't decrypt within `[0, max]`.
    ///
    /// Soundness note: this trusts that the prover's published `aggregate_ct` is
    /// the honest homomorphic sum of value-equality-proven ciphertexts — which
    /// is exactly what `verify_and_aggregate` (the proven guest) checks. So the
    /// funder reads the number on the proof's authority, not by re-summing.
    pub fn open_aggregate(&self, aggregate_ct: &Ciphertext, max: u64) -> Option<u64> {
        let point = elgamal::decrypt_point(aggregate_ct, &self.aggregate_secret).ok()?;
        elgamal::recover_value(&point, max)
    }

    /// Decrypt every site, verify each opening against its commitment, then
    /// verify the summed values reopen the on-chain aggregate. On success the
    /// funder has independently confirmed the sealed total is honest.
    pub fn audit(
        &self,
        sites: &[SealedSite],
        onchain_summed_commitment: &[u8; 32],
    ) -> Result<AuditReport, AuditError> {
        let mut per_site = Vec::with_capacity(sites.len());
        let mut total: u64 = 0;
        let mut sum_v = Scalar::ZERO;
        let mut sum_r = Scalar::ZERO;

        for site in sites {
            let opening = open(&site.opening, &self.sealed_secret)
                .map_err(|e| match e {
                    OpeningError::Decrypt => AuditError::Decrypt(site.device_id),
                    OpeningError::Malformed => AuditError::CommitmentMismatch(site.device_id),
                })?;

            // The opening must reopen exactly the on-chain commitment.
            let recomputed = self
                .gens
                .commit(Scalar::from(opening.value), opening.blinding)
                .compress();
            if recomputed != site.commitment {
                return Err(AuditError::CommitmentMismatch(site.device_id));
            }

            per_site.push((site.device_id, opening.value));
            total += opening.value;
            sum_v += Scalar::from(opening.value);
            sum_r += opening.blinding;
        }

        // The sealed aggregate must open to the same total.
        let reopened = self.gens.commit(sum_v, sum_r).compress().to_bytes();
        if &reopened != onchain_summed_commitment {
            return Err(AuditError::AggregateMismatch);
        }

        Ok(AuditReport { per_site, total })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;
    use sensor::{seal, Opening};

    fn rand_scalar() -> Scalar {
        let mut w = [0u8; 64];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut w);
        Scalar::from_bytes_mod_order_wide(&w)
    }

    #[test]
    fn funder_opens_and_matches_aggregate() {
        let funder = Funder::generate(0, OsRng);
        let sealed_pub = funder.pubkeys().sealed;
        let gens = Generators::new();

        let values = [10u64, 25, 7];
        let blindings = [Scalar::from(3u64), Scalar::from(5u64), Scalar::from(9u64)];

        let mut sites = Vec::new();
        let mut sum_v = Scalar::ZERO;
        let mut sum_r = Scalar::ZERO;
        for (i, (&v, &r)) in values.iter().zip(blindings.iter()).enumerate() {
            let commitment = gens.commit(Scalar::from(v), r).compress();
            let opening = seal(&Opening { value: v, blinding: r }, 0, &sealed_pub, OsRng);
            sites.push(SealedSite { device_id: i as u64, commitment, opening });
            sum_v += Scalar::from(v);
            sum_r += r;
        }
        let aggregate = gens.commit(sum_v, sum_r).compress().to_bytes();

        let report = funder.audit(&sites, &aggregate).unwrap();
        assert_eq!(report.total, 42);
        assert_eq!(report.per_site, vec![(0, 10), (1, 25), (2, 7)]);
    }

    #[test]
    fn aggregate_mismatch_is_caught() {
        let funder = Funder::generate(0, OsRng);
        let sealed_pub = funder.pubkeys().sealed;
        let gens = Generators::new();

        let commitment = gens.commit(Scalar::from(10u64), Scalar::from(3u64)).compress();
        let opening = seal(&Opening { value: 10, blinding: Scalar::from(3u64) }, 0, &sealed_pub, OsRng);
        let sites = vec![SealedSite { device_id: 0, commitment, opening }];

        let bogus = [7u8; 32];
        assert_eq!(funder.audit(&sites, &bogus), Err(AuditError::AggregateMismatch));
    }

    #[test]
    fn single_funder_opens_aggregate_with_one_decryption() {
        // The decoupled-access workflow: a single funder reads Σv from the summed
        // ElGamal ciphertext, never touching individual readings.
        let funder = Funder::generate(0, OsRng);
        let agg_key = funder.pubkeys().aggregate;
        let values = [10u64, 25, 7, 40, 3];

        let cts: Vec<Ciphertext> =
            values.iter().map(|&v| elgamal::encrypt(v, &agg_key, rand_scalar())).collect();
        let summed = elgamal::sum(&cts).unwrap();

        assert_eq!(funder.open_aggregate(&summed, 1000), Some(values.iter().sum()));

        // A different funder cannot read it.
        let other = Funder::generate(1, OsRng);
        assert_eq!(other.open_aggregate(&summed, 1000), None);
    }
}

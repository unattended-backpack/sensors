//! Exponential ElGamal over ristretto — the additively-homomorphic *aggregate
//! channel*.
//!
//! A sensor encrypts its value `v` to a funder's ElGamal key `Y = y·G` as
//! `(a·G, v·G + a·Y)` with fresh `a`. This is additively homomorphic: summing
//! ciphertexts yields an encryption of the sum. So the **blind prover** can add
//! every sensor's ciphertext into one aggregate ciphertext while learning
//! nothing, and a **single funder** decrypts that one ciphertext to read `Σv` —
//! never touching an individual reading, and learning *only* the sum.
//!
//! This is a separate channel from the per-sensor `(v, r)` openings: it carries
//! the *value* only (recoverable via a bounded discrete log) and is the basis
//! for letting the aggregate and individual audits have different access
//! structures (e.g. aggregate readable by one funder, individual by a quorum).
//!
//! Decryption recovers `v·G`; turning that back into the integer `v` is a
//! discrete log, feasible only because aggregate values are bounded. Encryption
//! takes its randomness as an argument so this module stays RNG-free (the sensor
//! supplies it).

use crate::error::ProtocolError;
use alloc::collections::BTreeMap;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};

/// A funder's ElGamal public key, `Y = y·G`. (Distinct from the x25519 key used
/// for the individual `(v, r)` opening channel.)
pub type PublicKey = RistrettoPoint;

/// Derive the public key for a secret scalar `y`. Keygen itself (drawing `y`)
/// lives host-side; this is the RNG-free half.
pub fn public_key(secret: &Scalar) -> PublicKey {
    secret * G
}

/// An exponential-ElGamal ciphertext: `(c1, c2) = (a·G, v·G + a·Y)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ciphertext {
    pub c1: CompressedRistretto,
    pub c2: CompressedRistretto,
}

impl Ciphertext {
    /// 64-byte wire encoding: `c1 ‖ c2`.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(self.c1.as_bytes());
        b[32..].copy_from_slice(self.c2.as_bytes());
        b
    }

    pub fn from_bytes(b: &[u8; 64]) -> Ciphertext {
        let mut c1 = [0u8; 32];
        let mut c2 = [0u8; 32];
        c1.copy_from_slice(&b[..32]);
        c2.copy_from_slice(&b[32..]);
        Ciphertext { c1: CompressedRistretto(c1), c2: CompressedRistretto(c2) }
    }
}

/// Encrypt `value` to `pubkey` with the supplied `randomness` (`a`).
pub fn encrypt(value: u64, pubkey: &PublicKey, randomness: Scalar) -> Ciphertext {
    Ciphertext {
        c1: (randomness * G).compress(),
        c2: (Scalar::from(value) * G + randomness * pubkey).compress(),
    }
}

/// Homomorphically sum ciphertexts (all encrypted to the *same* key). The result
/// decrypts to the sum of the plaintexts. Errors if any point is malformed.
pub fn sum(cts: &[Ciphertext]) -> Result<Ciphertext, ProtocolError> {
    let mut c1 = RistrettoPoint::identity();
    let mut c2 = RistrettoPoint::identity();
    for ct in cts {
        c1 += ct.c1.decompress().ok_or(ProtocolError::MalformedCiphertext)?;
        c2 += ct.c2.decompress().ok_or(ProtocolError::MalformedCiphertext)?;
    }
    Ok(Ciphertext { c1: c1.compress(), c2: c2.compress() })
}

/// Decrypt to the point `v·G`. The caller recovers the integer with
/// [`recover_value`].
pub fn decrypt_point(ct: &Ciphertext, secret: &Scalar) -> Result<RistrettoPoint, ProtocolError> {
    let c1 = ct.c1.decompress().ok_or(ProtocolError::MalformedCiphertext)?;
    let c2 = ct.c2.decompress().ok_or(ProtocolError::MalformedCiphertext)?;
    Ok(c2 - secret * c1)
}

/// Solve the bounded discrete log: find `v ∈ [0, max]` with `v·G == point`, or
/// `None`. Baby-step/giant-step, so cost is ~`√max` — fine because aggregate
/// values are bounded by construction.
pub fn recover_value(point: &RistrettoPoint, max: u64) -> Option<u64> {
    let m = isqrt(max) + 1;

    // Baby steps: j·G ↦ j for j in [0, m).
    let mut table: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut cur = RistrettoPoint::identity();
    for j in 0..m {
        table.insert(cur.compress().to_bytes(), j);
        cur += G;
    }

    // Giant steps: subtract m·G each iteration.
    let stride = Scalar::from(m) * G;
    let mut gamma = *point;
    for i in 0..=m {
        if let Some(&j) = table.get(&gamma.compress().to_bytes()) {
            let v = i.checked_mul(m)?.checked_add(j)?;
            if v <= max {
                return Some(v);
            }
        }
        gamma -= stride;
    }
    None
}

/// Integer square root (floor).
fn isqrt(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore};

    fn rand_scalar() -> Scalar {
        let mut w = [0u8; 64];
        OsRng.fill_bytes(&mut w);
        Scalar::from_bytes_mod_order_wide(&w)
    }

    #[test]
    fn encrypt_sum_decrypt_recovers_total() {
        let y = rand_scalar();
        let pk = public_key(&y);
        let values = [10u64, 25, 7, 40, 3];

        let cts: alloc::vec::Vec<Ciphertext> =
            values.iter().map(|&v| encrypt(v, &pk, rand_scalar())).collect();
        let agg = sum(&cts).unwrap();

        let point = decrypt_point(&agg, &y).unwrap();
        let total: u64 = values.iter().sum();
        assert_eq!(recover_value(&point, 1000), Some(total));
    }

    #[test]
    fn single_value_round_trips() {
        let y = rand_scalar();
        let pk = public_key(&y);
        let ct = encrypt(255, &pk, rand_scalar());
        let point = decrypt_point(&ct, &y).unwrap();
        assert_eq!(recover_value(&point, 255), Some(255));
        // Out of range → not found.
        assert_eq!(recover_value(&point, 254), None);
    }

    #[test]
    fn wrong_key_does_not_recover() {
        let pk = public_key(&rand_scalar());
        let ct = encrypt(42, &pk, rand_scalar());
        let point = decrypt_point(&ct, &rand_scalar()).unwrap();
        assert_eq!(recover_value(&point, 100), None);
    }

    #[test]
    fn ciphertext_bytes_round_trip() {
        let pk = public_key(&rand_scalar());
        let ct = encrypt(5, &pk, rand_scalar());
        assert_eq!(Ciphertext::from_bytes(&ct.to_bytes()), ct);
    }
}

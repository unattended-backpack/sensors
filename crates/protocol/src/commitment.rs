//! Pedersen commitments over ristretto.
//!
//! `C = v·G + r·H`. Hiding (reveals nothing about `v`) and binding (cannot be
//! reopened to a different `v`). Crucially **additively homomorphic**:
//! `Σ Cᵢ = (Σ vᵢ)·G + (Σ rᵢ)·H`, so the prover can sum sealed values without
//! ever seeing one — the basis of the whole "private aggregate".

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::RistrettoPoint,
    scalar::Scalar,
};
use sha2::{Digest, Sha512};

/// Domain-separation tag for deriving `H`. Changing this changes `H` and
/// invalidates every existing commitment, so it is frozen as part of the wire
/// format.
const H_DOMAIN: &[u8] = b"loranet/pedersen/generator-H/v1";

/// The two fixed generators `G` and `H` with unknown discrete-log relationship.
///
/// `G` is the ristretto basepoint. `H` is derived nothing-up-my-sleeve by
/// hashing a domain string to a curve point, so no party knows `k` with
/// `H = k·G` — which is what makes the commitment binding.
///
/// Deriving `H` costs a hash + map-to-curve, so build this **once** and reuse it
/// (the host holds one; the guest builds one at startup) rather than calling the
/// free [`commit`] helper in a hot loop.
#[derive(Clone, Copy, Debug)]
pub struct Generators {
    pub g: RistrettoPoint,
    pub h: RistrettoPoint,
}

impl Generators {
    /// Construct the canonical generators. Deterministic: same on every machine
    /// and inside the guest.
    pub fn new() -> Self {
        Self {
            g: RISTRETTO_BASEPOINT_POINT,
            h: Self::derive_h(),
        }
    }

    /// `commit(v, r) = v·G + r·H`.
    #[inline]
    pub fn commit(&self, v: Scalar, r: Scalar) -> RistrettoPoint {
        v * self.g + r * self.h
    }

    fn derive_h() -> RistrettoPoint {
        let digest = Sha512::digest(H_DOMAIN);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&digest);
        // `from_uniform_bytes` is a uniform map to the ristretto group, so the
        // result has no known discrete log relative to G.
        RistrettoPoint::from_uniform_bytes(&wide)
    }
}

impl Default for Generators {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience `commit(v, r) = v·G + r·H` using the canonical generators.
///
/// Rebuilds the generators each call; fine for one-off use and tests, but on a
/// hot path hold a [`Generators`] and call [`Generators::commit`].
pub fn commit(v: Scalar, r: Scalar) -> RistrettoPoint {
    Generators::new().commit(v, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h_is_stable_and_distinct_from_g() {
        let gens = Generators::new();
        assert_eq!(gens.g, RISTRETTO_BASEPOINT_POINT);
        assert_ne!(gens.h, gens.g);
        // Deterministic across constructions.
        assert_eq!(gens.h, Generators::new().h);
    }

    #[test]
    fn commitment_is_additively_homomorphic() {
        // Σ commit(vᵢ, rᵢ) == commit(Σ vᵢ, Σ rᵢ). This is the property the
        // whole aggregation rests on.
        let gens = Generators::new();
        let vals = [3u64, 17, 42, 1, 100];
        let blinds = [7u64, 11, 13, 19, 23];

        let mut sum_c = <RistrettoPoint as curve25519_dalek::traits::Identity>::identity();
        let mut sum_v = Scalar::ZERO;
        let mut sum_r = Scalar::ZERO;
        for (&v, &r) in vals.iter().zip(blinds.iter()) {
            let vs = Scalar::from(v);
            let rs = Scalar::from(r);
            sum_c = sum_c + gens.commit(vs, rs);
            sum_v += vs;
            sum_r += rs;
        }
        assert_eq!(sum_c, gens.commit(sum_v, sum_r));
    }

    #[test]
    fn commitment_is_binding_under_distinct_values() {
        let gens = Generators::new();
        let r = Scalar::from(99u64);
        assert_ne!(gens.commit(Scalar::from(10u64), r), gens.commit(Scalar::from(11u64), r));
    }
}

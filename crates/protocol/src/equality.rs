//! The value-equality proof — the load-bearing binding for the aggregate channel.
//!
//! A sensor commits to its value `C = v·G + r·H` and *separately* encrypts it to
//! a funder as `ct = (a·G, v·G + a·Y)`. Nothing yet forces the `v` inside `ct`
//! to equal the `v` inside `C`; a dishonest device could put one value in the
//! commitment (which feeds the on-chain aggregate) and another in the ciphertext
//! (which the funder reads). This proof closes that gap.
//!
//! It is a standard generalized-Schnorr (Maurer) Sigma protocol made
//! non-interactive with Fiat–Shamir, proving knowledge of `(v, r, a)` such that
//!
//! * `C  = v·G + r·H`
//! * `c1 = a·G`
//! * `c2 = v·G + a·Y`
//!
//! with the **same `v`** in the first and third relations. The verifier (the
//! zkVM guest, via [`crate::verify_and_aggregate`]) checks it using only public
//! values — it never learns `v`, preserving the blind prover. With this verified
//! per sensor, the homomorphic sum of the `ct`s is guaranteed to decrypt to the
//! same total committed in `Σ Cᵢ`, so a funder can trust the aggregate it reads
//! without re-summing the per-sensor ciphertexts.
//!
//! Note: this is a Sigma protocol composed over the maintained curve25519-dalek
//! group, not a hand-rolled primitive. Proving takes its nonces as arguments so
//! the module stays RNG-free; the sensor supplies them.

use crate::commitment::Generators;
use crate::elgamal::Ciphertext;
use alloc::vec::Vec;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::{Identity, VartimeMultiscalarMul},
};
use sha2::{Digest, Sha512};

const CHALLENGE_DOMAIN: &[u8] = b"loranet/value-equality/challenge/v1";

/// A non-interactive proof that a commitment and an ElGamal ciphertext encode
/// the same value. 3 points + 3 scalars = 192 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EqualityProof {
    pub t1: CompressedRistretto,
    pub t2: CompressedRistretto,
    pub t3: CompressedRistretto,
    pub s_v: Scalar,
    pub s_r: Scalar,
    pub s_a: Scalar,
}

/// The random nonces a prover draws (`k_v, k_r, k_a`). Separated out so proving
/// stays RNG-free; the sensor fills these from its CSPRNG.
#[derive(Clone, Copy, Debug)]
pub struct ProofNonces {
    pub k_v: Scalar,
    pub k_r: Scalar,
    pub k_a: Scalar,
}

/// Fiat–Shamir challenge over all public points.
fn challenge(
    y: &RistrettoPoint,
    c: &RistrettoPoint,
    c1: &RistrettoPoint,
    c2: &RistrettoPoint,
    t1: &RistrettoPoint,
    t2: &RistrettoPoint,
    t3: &RistrettoPoint,
) -> Scalar {
    let gens = Generators::new();
    let mut h = Sha512::new();
    h.update(CHALLENGE_DOMAIN);
    for p in [&G, &gens.h, y, c, c1, c2, t1, t2, t3] {
        h.update(p.compress().as_bytes());
    }
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&h.finalize());
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Produce a proof that `commitment` and `ct` both encode `value`, given the
/// witnesses `(value, blinding r, ciphertext randomness a)` and fresh `nonces`.
///
/// `commitment` and `ct` must be the ones actually published (the proof binds to
/// them). Returns `None` only if a published point fails to decompress, which
/// cannot happen for honestly-built inputs.
pub fn prove(
    value: u64,
    blinding: Scalar,
    randomness: Scalar,
    commitment: &CompressedRistretto,
    ct: &Ciphertext,
    pubkey: &RistrettoPoint,
    nonces: ProofNonces,
) -> Option<EqualityProof> {
    let gens = Generators::new();
    let c = commitment.decompress()?;
    let c1 = ct.c1.decompress()?;
    let c2 = ct.c2.decompress()?;

    let t1 = nonces.k_v * G + nonces.k_r * gens.h;
    let t2 = nonces.k_a * G;
    let t3 = nonces.k_v * G + nonces.k_a * pubkey;

    let e = challenge(pubkey, &c, &c1, &c2, &t1, &t2, &t3);

    let v = Scalar::from(value);
    Some(EqualityProof {
        t1: t1.compress(),
        t2: t2.compress(),
        t3: t3.compress(),
        s_v: nonces.k_v + e * v,
        s_r: nonces.k_r + e * blinding,
        s_a: nonces.k_a + e * randomness,
    })
}

/// Verify a proof against the public `commitment`, ciphertext `ct`, and funder
/// key. `false` on any malformed point or failed equation.
pub fn verify(
    proof: &EqualityProof,
    commitment: &CompressedRistretto,
    ct: &Ciphertext,
    pubkey: &RistrettoPoint,
) -> bool {
    let gens = Generators::new();
    let (Some(c), Some(c1), Some(c2), Some(t1), Some(t2), Some(t3)) = (
        commitment.decompress(),
        ct.c1.decompress(),
        ct.c2.decompress(),
        proof.t1.decompress(),
        proof.t2.decompress(),
        proof.t3.decompress(),
    ) else {
        return false;
    };

    let e = challenge(pubkey, &c, &c1, &c2, &t1, &t2, &t3);

    // C relation: s_v·G + s_r·H == T1 + e·C
    let lhs1 = proof.s_v * G + proof.s_r * gens.h;
    let rhs1 = t1 + e * c;
    // c1 relation: s_a·G == T2 + e·c1
    let lhs2 = proof.s_a * G;
    let rhs2 = t2 + e * c1;
    // c2 relation (shares s_v with the C relation): s_v·G + s_a·Y == T3 + e·c2
    let lhs3 = proof.s_v * G + proof.s_a * pubkey;
    let rhs3 = t3 + e * c2;

    lhs1 == rhs1 && lhs2 == rhs2 && lhs3 == rhs3
}

const BATCH_DOMAIN: &[u8] = b"loranet/value-equality/batch/v1";

/// Batch-verify many `(commitment, ciphertext, proof)` tuples against a single
/// funder key `pubkey` in one multiscalar multiplication — the hot path for the
/// aggregate channel (the dominant guest cost is these scalar-mults).
///
/// This is a random-linear-combination of the per-proof equations [`verify`]
/// checks. For proof `i` with challenge `eᵢ`, the three relations rearranged to
/// `… = 𝒪` are weighted by `(ρ^{3i+1}, ρ^{3i+2}, ρ^{3i+3})` and summed:
///
/// ```text
/// Σᵢ  w1ᵢ·(s_v·G + s_r·H − t1 − eᵢ·C)
///   + w2ᵢ·(s_a·G        − t2 − eᵢ·c1)
///   + w3ᵢ·(s_v·G + s_a·Y − t3 − eᵢ·c2)   =?  𝒪
/// ```
///
/// Collapsed into one `vartime_multiscalar_mul` over `G, H, Y` (shared) plus the
/// six per-proof points. **Completeness is exact** (every proof valid ⇒ batch is
/// `𝒪`); **soundness error ≤ 3N/q**: `ρ` is a Fiat–Shamir challenge over the key
/// and every proof, so a prover cannot craft a cancelling batch (changing any
/// proof re-randomizes `ρ`). Returns `false` on any malformed point or if the
/// combined equation is not the identity. A batch failure is all-or-nothing — it
/// does not say *which* proof failed; per-proof attribution is the caller's job
/// (done cheaply on the native side before proving).
pub fn verify_batch(
    items: &[(&CompressedRistretto, &Ciphertext, &EqualityProof)],
    pubkey: &RistrettoPoint,
) -> bool {
    if items.is_empty() {
        return true;
    }
    let gens = Generators::new(); // H derived once for the whole batch

    // Decompress every point and recompute each per-proof challenge (identical
    // to `verify`), bailing on any malformed point.
    struct Row {
        c: RistrettoPoint,
        c1: RistrettoPoint,
        c2: RistrettoPoint,
        t1: RistrettoPoint,
        t2: RistrettoPoint,
        t3: RistrettoPoint,
        e: Scalar,
        s_v: Scalar,
        s_r: Scalar,
        s_a: Scalar,
    }
    let mut rows: Vec<Row> = Vec::with_capacity(items.len());
    for (cc, ct, pf) in items {
        let (Some(c), Some(c1), Some(c2), Some(t1), Some(t2), Some(t3)) = (
            cc.decompress(),
            ct.c1.decompress(),
            ct.c2.decompress(),
            pf.t1.decompress(),
            pf.t2.decompress(),
            pf.t3.decompress(),
        ) else {
            return false;
        };
        let e = challenge(pubkey, &c, &c1, &c2, &t1, &t2, &t3);
        rows.push(Row { c, c1, c2, t1, t2, t3, e, s_v: pf.s_v, s_r: pf.s_r, s_a: pf.s_a });
    }

    // Fiat–Shamir batch challenge ρ over the funder key and every proof, so the
    // weights are unpredictable to the prover.
    let rho = {
        let mut h = Sha512::new();
        h.update(BATCH_DOMAIN);
        h.update(pubkey.compress().as_bytes());
        for r in &rows {
            for p in [&r.c, &r.c1, &r.c2, &r.t1, &r.t2, &r.t3] {
                h.update(p.compress().as_bytes());
            }
            h.update(r.s_v.as_bytes());
            h.update(r.s_r.as_bytes());
            h.update(r.s_a.as_bytes());
        }
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&h.finalize());
        Scalar::from_bytes_mod_order_wide(&wide)
    };

    let mut scalars: Vec<Scalar> = Vec::with_capacity(3 + 6 * rows.len());
    let mut points: Vec<RistrettoPoint> = Vec::with_capacity(3 + 6 * rows.len());

    let mut g_acc = Scalar::ZERO; // coeff on G
    let mut h_acc = Scalar::ZERO; // coeff on H
    let mut y_acc = Scalar::ZERO; // coeff on the funder key Y

    let mut w = rho; // running ρ^k, starting at ρ^1
    for r in &rows {
        let w1 = w;
        w *= rho;
        let w2 = w;
        w *= rho;
        let w3 = w;
        w *= rho;

        g_acc += w1 * r.s_v + w2 * r.s_a + w3 * r.s_v;
        h_acc += w1 * r.s_r;
        y_acc += w3 * r.s_a;

        scalars.push(-w1);
        points.push(r.t1);
        scalars.push(-(w1 * r.e));
        points.push(r.c);
        scalars.push(-w2);
        points.push(r.t2);
        scalars.push(-(w2 * r.e));
        points.push(r.c1);
        scalars.push(-w3);
        points.push(r.t3);
        scalars.push(-(w3 * r.e));
        points.push(r.c2);
    }
    scalars.push(g_acc);
    points.push(G);
    scalars.push(h_acc);
    points.push(gens.h);
    scalars.push(y_acc);
    points.push(*pubkey);

    RistrettoPoint::vartime_multiscalar_mul(scalars, points) == RistrettoPoint::identity()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elgamal;
    use rand_core::{OsRng, RngCore};

    fn rand_scalar() -> Scalar {
        let mut w = [0u8; 64];
        OsRng.fill_bytes(&mut w);
        Scalar::from_bytes_mod_order_wide(&w)
    }

    fn nonces() -> ProofNonces {
        ProofNonces { k_v: rand_scalar(), k_r: rand_scalar(), k_a: rand_scalar() }
    }

    #[test]
    fn honest_proof_verifies() {
        let gens = Generators::new();
        let y = rand_scalar();
        let pk = elgamal::public_key(&y);

        let v = 137u64;
        let r = rand_scalar();
        let a = rand_scalar();
        let commitment = gens.commit(Scalar::from(v), r).compress();
        let ct = elgamal::encrypt(v, &pk, a);

        let proof = prove(v, r, a, &commitment, &ct, &pk, nonces()).unwrap();
        assert!(verify(&proof, &commitment, &ct, &pk));
    }

    #[test]
    fn mismatched_value_cannot_be_proven() {
        // Commit to one value, encrypt another: no honest proof should verify.
        let gens = Generators::new();
        let y = rand_scalar();
        let pk = elgamal::public_key(&y);

        let r = rand_scalar();
        let a = rand_scalar();
        let commitment = gens.commit(Scalar::from(100u64), r).compress();
        let ct = elgamal::encrypt(101, &pk, a); // different v

        // A prover that tries to prove value 100 (matching the commitment) will
        // produce s_a bound to value 100, but the ciphertext encodes 101, so the
        // third relation fails.
        let proof = prove(100, r, a, &commitment, &ct, &pk, nonces()).unwrap();
        assert!(!verify(&proof, &commitment, &ct, &pk));
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let gens = Generators::new();
        let y = rand_scalar();
        let pk = elgamal::public_key(&y);
        let v = 50u64;
        let r = rand_scalar();
        let a = rand_scalar();
        let commitment = gens.commit(Scalar::from(v), r).compress();
        let ct = elgamal::encrypt(v, &pk, a);

        let mut proof = prove(v, r, a, &commitment, &ct, &pk, nonces()).unwrap();
        proof.s_v += Scalar::ONE;
        assert!(!verify(&proof, &commitment, &ct, &pk));
    }

    #[test]
    fn batch_verifies_honest_and_rejects_tampered() {
        let gens = Generators::new();
        let y = rand_scalar();
        let pk = elgamal::public_key(&y);

        let mut owned = Vec::new();
        for v in [3u64, 17, 42, 100, 7] {
            let r = rand_scalar();
            let a = rand_scalar();
            let commitment = gens.commit(Scalar::from(v), r).compress();
            let ct = elgamal::encrypt(v, &pk, a);
            let proof = prove(v, r, a, &commitment, &ct, &pk, nonces()).unwrap();
            owned.push((commitment, ct, proof));
        }
        let items: Vec<_> = owned.iter().map(|(c, ct, p)| (c, ct, p)).collect();
        assert!(verify_batch(&items, &pk), "honest batch must verify");

        // Tamper one proof: the whole batch must now fail.
        let mut bad = owned.clone();
        bad[2].2.s_v += Scalar::ONE;
        let items_bad: Vec<_> = bad.iter().map(|(c, ct, p)| (c, ct, p)).collect();
        assert!(!verify_batch(&items_bad, &pk), "tampered batch must be rejected");

        // A batch agreeing per-proof with `verify` must agree as a batch too.
        for (c, ct, p) in &items {
            assert!(verify(p, c, ct, &pk));
        }
    }

    #[test]
    fn proof_does_not_transfer_to_other_ciphertext() {
        let gens = Generators::new();
        let y = rand_scalar();
        let pk = elgamal::public_key(&y);
        let v = 9u64;
        let r = rand_scalar();
        let a = rand_scalar();
        let commitment = gens.commit(Scalar::from(v), r).compress();
        let ct = elgamal::encrypt(v, &pk, a);
        let proof = prove(v, r, a, &commitment, &ct, &pk, nonces()).unwrap();

        let other = elgamal::encrypt(v, &pk, rand_scalar());
        assert!(!verify(&proof, &commitment, &other, &pk));
    }
}

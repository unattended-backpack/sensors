//! Blob polynomial binding — the in-guest half of the EIP-4844 content binding.
//!
//! The DA payload is encoded into the 4096 field elements of a 4844 blob. The
//! blob's KZG commitment defines a polynomial `P`; the guest, *without computing
//! any KZG* (it never sees the trusted setup), evaluates `P` at a Fiat-Shamir
//! point `z = H(commitment)` using the barycentric formula and outputs `(z, y)`.
//!
//! On-chain, the point-evaluation precompile checks the posted blob really opens
//! to `y` at `z`. Since `z` is unpredictable (derived from the commitment, which
//! binds the blob) and `y` comes from the proof's data, agreement at `z` forces
//! the blob's polynomial to equal the guest's data polynomial (Schwartz–Zippel).
//! So the proof's data is provably exactly what landed in the blob — no in-guest
//! KZG required.
//!
//! Everything here is pure-Rust BLS12-381 scalar arithmetic so it runs unchanged
//! inside a zkVM guest. The host (`da` crate) computes the matching commitment
//! and opening proof with c-kzg; a cross-check test asserts this `evaluate`
//! agrees with c-kzg's evaluation.

use alloc::vec::Vec;
use bls12_381::Scalar;
use sha2::{Digest, Sha256, Sha512};

/// 4844 blob size.
pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
pub const BYTES_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB * 32;
const LOG2_FE: u32 = 12; // 2^12 = 4096
/// Usable bytes per field element (top byte left zero so the value is canonical).
const BYTES_PER_FE_DATA: usize = 31;

/// `(r - 1) / 4096` in little-endian u64 limbs. The 4096-th root of unity is
/// `7^this` — the 4844 spec's primitive root (base 7), which c-kzg uses, so the
/// polynomial here matches c-kzg's.
const ROOT_OF_UNITY_EXP: [u64; 4] =
    [0xbfeffffffff00000, 0x80553bda402fffe5, 0xd483339d80809a1d, 0x00073eda753299d7];

const FS_DOMAIN: &[u8] = b"loranet/blob-eval/fiat-shamir/v1";

/// `(z, y, da_hash)` a guest commits for the blob binding. All big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobBinding {
    /// Blob versioned hash (= committed `da_hash`).
    pub da_hash: [u8; 32],
    /// Fiat-Shamir evaluation point.
    pub z: [u8; 32],
    /// Claimed evaluation `P(z)`.
    pub y: [u8; 32],
}

/// The primitive 4096-th root of unity (base 7), matching the 4844 spec / c-kzg.
fn root_of_unity() -> Scalar {
    Scalar::from(7u64).pow_vartime(&ROOT_OF_UNITY_EXP)
}

/// Scalar → 32-byte big-endian (c-kzg / EVM convention; `to_bytes` is LE).
fn scalar_to_be(s: &Scalar) -> [u8; 32] {
    let mut b = s.to_bytes();
    b.reverse();
    b
}

/// 32-byte big-endian → Scalar (canonical only).
fn scalar_from_be(be: &[u8; 32]) -> Option<Scalar> {
    let mut le = *be;
    le.reverse();
    Option::from(Scalar::from_bytes(&le))
}

/// Reverse the low `LOG2_FE` bits of `i` (the 4844 bit-reversal permutation).
fn bit_reverse(i: usize) -> usize {
    ((i as u32).reverse_bits() >> (u32::BITS - LOG2_FE)) as usize
}

/// Encode payload bytes into the blob's field elements. `fe[0]` holds the byte
/// length; the rest pack 31 data bytes each (low bytes, top byte zero → always
/// canonical). Panics if the payload exceeds one blob.
pub fn encode_to_field_elements(payload: &[u8]) -> Vec<Scalar> {
    let capacity = (FIELD_ELEMENTS_PER_BLOB - 1) * BYTES_PER_FE_DATA;
    assert!(payload.len() <= capacity, "payload exceeds one blob");

    let mut fes = Vec::with_capacity(FIELD_ELEMENTS_PER_BLOB);
    fes.push(Scalar::from(payload.len() as u64));
    for chunk in payload.chunks(BYTES_PER_FE_DATA) {
        let mut le = [0u8; 32];
        le[..chunk.len()].copy_from_slice(chunk);
        fes.push(Option::from(Scalar::from_bytes(&le)).expect("31-byte value is canonical"));
    }
    while fes.len() < FIELD_ELEMENTS_PER_BLOB {
        fes.push(Scalar::from(0u64));
    }
    fes
}

/// Serialize field elements to the 131072-byte blob (each FE big-endian).
pub fn field_elements_to_blob_bytes(fes: &[Scalar]) -> Vec<u8> {
    assert_eq!(fes.len(), FIELD_ELEMENTS_PER_BLOB);
    let mut out = Vec::with_capacity(BYTES_PER_BLOB);
    for fe in fes {
        out.extend_from_slice(&scalar_to_be(fe));
    }
    out
}

/// Recover the payload from blob bytes (inverse of the encoding above).
pub fn decode_blob_bytes(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() != BYTES_PER_BLOB {
        return None;
    }
    let mut be = [0u8; 32];
    be.copy_from_slice(&blob[..32]);
    let len_fe = scalar_from_be(&be)?;
    // length lives in the low 8 bytes of the (LE) scalar
    let le = len_fe.to_bytes();
    let mut len_bytes = [0u8; 8];
    len_bytes.copy_from_slice(&le[..8]);
    let len = u64::from_le_bytes(len_bytes) as usize;

    let mut out = Vec::with_capacity(len);
    let mut fe_index = 1;
    while out.len() < len {
        let start = fe_index * 32;
        be.copy_from_slice(blob.get(start..start + 32)?);
        let fe = scalar_from_be(&be)?;
        let le = fe.to_bytes();
        let take = core::cmp::min(BYTES_PER_FE_DATA, len - out.len());
        out.extend_from_slice(&le[..take]);
        fe_index += 1;
    }
    Some(out)
}

/// Fiat-Shamir evaluation point derived from the blob commitment.
pub fn fiat_shamir_z(commitment: &[u8; 48]) -> Scalar {
    let mut h = Sha512::new();
    h.update(FS_DOMAIN);
    h.update(commitment);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&h.finalize());
    Scalar::from_bytes_wide(&wide)
}

/// The blob versioned hash: `0x01 ‖ sha256(commitment)[1..]`.
pub fn versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    let mut h: [u8; 32] = Sha256::digest(commitment).into();
    h[0] = 0x01;
    h
}

/// Evaluate the blob polynomial (in evaluation form, bit-reversed) at `z` via the
/// barycentric formula. Matches the 4844 spec / c-kzg.
pub fn evaluate(fes: &[Scalar], z: Scalar) -> Scalar {
    assert_eq!(fes.len(), FIELD_ELEMENTS_PER_BLOB);
    let root = root_of_unity();

    // Roots of unity, reordered bit-reversed so `roots_brp[i]` pairs with `fes[i]`.
    let mut roots = Vec::with_capacity(FIELD_ELEMENTS_PER_BLOB);
    let mut cur = Scalar::from(1u64);
    for _ in 0..FIELD_ELEMENTS_PER_BLOB {
        roots.push(cur);
        cur *= root;
    }
    let roots_brp: Vec<Scalar> =
        (0..FIELD_ELEMENTS_PER_BLOB).map(|i| roots[bit_reverse(i)]).collect();

    // Batch-invert all denominators `z - roots_brp[i]` with one field inversion
    // (Montgomery's trick) instead of 4096 — the dominant guest-cycle cost.
    let denom: Vec<Scalar> = roots_brp.iter().map(|rb| z - rb).collect();
    let zero = Scalar::from(0u64);
    let invs = match batch_invert(&denom) {
        Some(v) => v,
        None => {
            // z coincided with a root (negligible for Fiat-Shamir z); return fe.
            for i in 0..FIELD_ELEMENTS_PER_BLOB {
                if denom[i] == zero {
                    return fes[i];
                }
            }
            unreachable!("batch_invert is None only when some denominator is zero");
        }
    };

    let mut result = zero;
    for i in 0..FIELD_ELEMENTS_PER_BLOB {
        result += fes[i] * roots_brp[i] * invs[i];
    }

    let width = Scalar::from(FIELD_ELEMENTS_PER_BLOB as u64);
    let inv_width = Option::<Scalar>::from(width.invert()).expect("4096 invertible");
    let z_pow = z.pow_vartime(&[FIELD_ELEMENTS_PER_BLOB as u64, 0, 0, 0]);
    result * (z_pow - Scalar::from(1u64)) * inv_width
}

/// Montgomery batch inversion: invert every element with a single field
/// inversion plus `~3n` multiplications. Returns `None` if any element is zero.
fn batch_invert(elems: &[Scalar]) -> Option<Vec<Scalar>> {
    let n = elems.len();
    let mut prefix = Vec::with_capacity(n);
    let mut acc = Scalar::from(1u64);
    for e in elems {
        prefix.push(acc);
        acc *= e;
    }
    let mut inv_acc = Option::<Scalar>::from(acc.invert())?;
    let mut out = alloc::vec![Scalar::from(0u64); n];
    for i in (0..n).rev() {
        out[i] = prefix[i] * inv_acc;
        inv_acc *= elems[i];
    }
    Some(out)
}

/// Full guest binding: encode the payload, derive `z` from the commitment, and
/// evaluate `y = P(z)`. Returns the `(da_hash, z, y)` the proof commits.
pub fn bind(payload: &[u8], commitment: &[u8; 48]) -> BlobBinding {
    let fes = encode_to_field_elements(payload);
    let z = fiat_shamir_z(commitment);
    let y = evaluate(&fes, z);
    BlobBinding {
        da_hash: versioned_hash(commitment),
        z: scalar_to_be(&z),
        y: scalar_to_be(&y),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_blob_round_trips() {
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let fes = encode_to_field_elements(&payload);
        let blob = field_elements_to_blob_bytes(&fes);
        assert_eq!(blob.len(), BYTES_PER_BLOB);
        assert_eq!(decode_blob_bytes(&blob).unwrap(), payload);
    }

    #[test]
    fn root_has_order_4096() {
        let root = root_of_unity();
        // root^4096 == 1, and root^2048 != 1 (primitive).
        assert_eq!(root.pow_vartime(&[4096, 0, 0, 0]), Scalar::from(1u64));
        assert_ne!(root.pow_vartime(&[2048, 0, 0, 0]), Scalar::from(1u64));
    }

    #[test]
    fn evaluation_at_a_root_returns_that_element() {
        // P(root_brp[i]) must equal fe[i].
        let payload: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let fes = encode_to_field_elements(&payload);
        let root = root_of_unity();
        let mut roots = Vec::new();
        let mut cur = Scalar::from(1u64);
        for _ in 0..FIELD_ELEMENTS_PER_BLOB {
            roots.push(cur);
            cur *= root;
        }
        for &i in &[0usize, 1, 7, 100, 4095] {
            let rb = roots[bit_reverse(i)];
            assert_eq!(evaluate(&fes, rb), fes[i], "i={i}");
        }
    }
}

//! Data-availability hash.
//!
//! Each sensor's encrypted opening is published to a (mocked) availability layer
//! and its hash committed on-chain as `da_hash`, so withholding the openings is
//! detectable and payout can be gated on publication. The opening *ciphertexts*
//! never reveal a value, so hashing them here keeps the prover blind.
//!
//! The hash is order-independent: openings may be collected from several exits
//! in any order, so we sort the per-item digests before folding them together.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const ITEM_TAG: &[u8] = b"loranet/da/item/v1";
const ROOT_TAG: &[u8] = b"loranet/da/root/v1";

/// Hash a set of published encrypted openings into the on-chain `da_hash`.
///
/// `openings` are opaque ciphertext blobs. The result is independent of their
/// order so that partial batches from different exits converge to the same hash.
pub fn hash_openings(openings: &[&[u8]]) -> [u8; 32] {
    let mut item_hashes: Vec<[u8; 32]> = openings
        .iter()
        .map(|o| {
            let mut h = Sha256::new();
            h.update(ITEM_TAG);
            h.update(o);
            h.finalize().into()
        })
        .collect();
    item_hashes.sort_unstable();

    let mut h = Sha256::new();
    h.update(ROOT_TAG);
    for ih in &item_hashes {
        h.update(ih);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_independent() {
        let a: &[u8] = b"ciphertext-a";
        let b: &[u8] = b"ciphertext-b";
        let c: &[u8] = b"ciphertext-c";
        assert_eq!(hash_openings(&[a, b, c]), hash_openings(&[c, a, b]));
    }

    #[test]
    fn content_sensitive() {
        let a: &[u8] = b"ciphertext-a";
        let b: &[u8] = b"ciphertext-b";
        assert_ne!(hash_openings(&[a]), hash_openings(&[b]));
    }
}
